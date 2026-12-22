/**
 * Sensor E — Fuentes externas de brechas. Apagado por defecto.
 *
 * Solo corre en dominios verificados (§5). Cada fuente tiene su interruptor, que debe valer exactamente
 * "true"; una fuente apagada no recibe ninguna petición:
 *  - MEF_ENABLE_EXTERNAL_BREACHES: XposedOrNot.
 *  - MEF_ENABLE_HUDSON_ROCK: Hudson Rock.
 *
 * A las fuentes solo se les envía el dominio, nunca correos ni usuarios:
 *  - XposedOrNot: brechas públicas del propio dominio (nombre, año y tipos de datos).
 *  - Hudson Rock: conteo de empleados y usuarios afectados por infostealers, y mes del último caso.
 *
 * Cero PII: la salida se construye desde cero con una lista de campos permitidos; nada se copia de la
 * respuesta. Los tipos de datos se reducen a categorías fijas y las fechas a año o mes. El único texto
 * externo que sale es el nombre de la brecha, y solo si pasa `safeBreachName`.
 * No incluye pasos de remediación.
 *
 * Antes de encender una fuente hay que aprobar sus condiciones de uso (ver README).
 */
import { registrableDomain } from '../domain';
import { maxRisk } from '../risk';
import type { Finding, RiskLevel, Sensor, SensorOutput } from '../types';
import { MEF_USER_AGENT } from './sensorD';
import type { FetchLike } from './sensorD';

export const XPOSEDORNOT_URL = 'https://api.xposedornot.com/v1/breaches';
export const HUDSON_ROCK_URL = 'https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain';

export type BreachSource = 'xposedornot' | 'hudsonrock';

/** Crédito que la UI debe mostrar junto a los datos: XposedOrNot lo exige en sus condiciones. */
export const BREACH_SOURCE_CREDITS: Record<BreachSource, { name: string; url: string }> = {
  xposedornot: { name: 'XposedOrNot', url: 'https://xposedornot.com' },
  hudsonrock: { name: 'Hudson Rock', url: 'https://www.hudsonrock.com' },
};

/** Menor que los 8 s del runner: una fuente lenta no hace perder la respuesta de la otra. */
const SOURCE_TIMEOUT_MS = 7_000;
const MAX_BODY_BYTES = 5_000_000;

type SourceFailure = 'rate_limited' | 'unavailable' | 'bad_response';
/** not_queried: la fuente está apagada o no aplica a este dominio (Hudson Rock solo admite el principal). */
export type SourceStatus = 'ok' | SourceFailure | 'not_queried';

const DATA_TYPES = [
  ['email', /e-?mail/i],
  ['password', /password|passcode|\bpins?\b/i],
  ['username', /user ?name|nickname/i],
  ['phone', /phone|mobile/i],
  ['ip_address', /\bip\b/i],
  ['address', /address|geographic|location|\b(?:city|country|zip|postal)/i],
  ['birth_date', /birth|\bages?\b/i],
  ['financial', /credit|debit|\bcards?\b|bank|payment|financ|purchase/i],
  ['government_id', /passport|social security|\bssn\b|national id|government|licen[cs]e|\btax/i],
  ['health', /health|medical/i],
  ['name', /\bnames?\b/i],
] as const satisfies ReadonlyArray<readonly [string, RegExp]>;

/** Categorías fijas: el texto original de la fuente nunca se devuelve. */
export type BreachDataType = (typeof DATA_TYPES)[number][0] | 'other';

export interface KnownBreach {
  name: string;
  year: number | null;
  dataTypes: BreachDataType[];
}

export interface SensorEData {
  sources: Record<BreachSource, SourceStatus>;
  /** null si la fuente no respondió. */
  breaches: {
    count: number;
    items: KnownBreach[];
    /** Brechas contadas cuyo nombre no se muestra porque podría contener datos personales. */
    unnamed: number;
  } | null;
  /** null si la fuente no respondió o no se consultó. Meses en formato AAAA-MM. */
  infostealers: {
    employees: number;
    users: number;
    lastEmployeeMonth: string | null;
    lastUserMonth: string | null;
  } | null;
}

// ---------- sanitización ----------

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Acepta nombres públicos normales; rechaza lo que pueda ser correo, credencial, URL, IP, teléfono o hash. */
function safeBreachName(v: unknown): string | null {
  if (typeof v !== 'string' || !/^[\p{L}\p{N}][\p{L}\p{N} ._\-&'()+!]{0,59}$/u.test(v)) return null;
  const longNumber = /\d{7,}/.test(v.replace(/[ ._\-()+]/g, ''));
  return longNumber || /\d+(?:\.\d+){3}/.test(v) || /[0-9a-f]{32}/i.test(v) ? null : v;
}

/** Reduce una fecha ISO a "AAAA-MM"; null si no es una fecha creíble. */
function isoMonth(v: unknown): string | null {
  const m = typeof v === 'string' ? /^((?:19|20)\d{2}-(?:0[1-9]|1[0-2]))(?!\d)/.exec(v) : null;
  return m ? m[1]! : null;
}

function dataTypes(v: unknown): BreachDataType[] {
  const found = new Set<BreachDataType>();
  for (const item of Array.isArray(v) ? v : []) {
    const hit = typeof item === 'string' ? DATA_TYPES.find(([, re]) => re.test(item)) : undefined;
    found.add(hit ? hit[0] : 'other');
  }
  return [...DATA_TYPES.map(([type]) => type), 'other' as const].filter((t) => found.has(t));
}

function parseBreaches(body: unknown, domain: string): NonNullable<SensorEData['breaches']> {
  // Sin brechas, XposedOrNot responde 200 con exposedBreaches: null.
  if (!isObject(body) || !('exposedBreaches' in body)) throw new SourceError('bad_response');
  const list = body.exposedBreaches ?? [];
  if (!Array.isArray(list) || !list.every((b) => isObject(b) && typeof b.domain === 'string')) throw new SourceError('bad_response');

  const own = (list as Array<Json & { domain: string }>).filter((b) => b.domain.trim().toLowerCase() === domain);
  const items = own.flatMap((b): KnownBreach[] => {
    const name = safeBreachName(b.breachID);
    const month = isoMonth(b.breachedDate);
    return name ? [{ name, year: month ? Number(month.slice(0, 4)) : null, dataTypes: dataTypes(b.exposedData) }] : [];
  });
  items.sort((a, b) => (b.year ?? 0) - (a.year ?? 0));
  return { count: own.length, items, unnamed: own.length - items.length };
}

function parseInfostealers(body: unknown): NonNullable<SensorEData['infostealers']> {
  if (!isObject(body)) throw new SourceError('bad_response');
  const count = (v: unknown): number => {
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw new SourceError('bad_response');
    return v;
  };
  return {
    employees: count(body.employees),
    users: count(body.users),
    lastEmployeeMonth: isoMonth(body.last_employee_compromised),
    lastUserMonth: isoMonth(body.last_user_compromised),
  };
}

// ---------- consulta ----------

/** Solo lleva un código fijo: nunca el cuerpo de la respuesta ni el mensaje original. */
class SourceError extends Error {
  constructor(readonly failure: SourceFailure) {
    super(failure);
  }
}

async function readJson(res: Response): Promise<unknown> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of (res.body ?? []) as AsyncIterable<Uint8Array>) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new SourceError('bad_response');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new SourceError('bad_response');
  }
}

type Env = Record<string, string | undefined>;

const SOURCE_SWITCH: Record<BreachSource, string> = {
  xposedornot: 'MEF_ENABLE_EXTERNAL_BREACHES',
  hudsonrock: 'MEF_ENABLE_HUDSON_ROCK',
};

/** Fuentes encendidas. Solo cuenta el valor exacto "true". */
export function enabledBreachSources(env: Env = process.env): BreachSource[] {
  return (Object.keys(SOURCE_SWITCH) as BreachSource[]).filter((s) => env[SOURCE_SWITCH[s]] === 'true');
}

export interface SensorEOptions {
  /** De dónde se leen los interruptores, en cada escaneo. Por defecto, process.env. */
  env?: Env;
  /** Inyecta fetch (tests). Por defecto, el fetch global de Node. */
  fetch?: FetchLike;
  sourceTimeoutMs?: number;
}

export async function queryBreachSources(
  domain: string,
  signal: AbortSignal,
  enabled: readonly BreachSource[],
  opts: Omit<SensorEOptions, 'env'> = {},
): Promise<SensorOutput<SensorEData>> {
  const doFetch: FetchLike = opts.fetch ?? ((url, init) => fetch(url, init));
  const limit = AbortSignal.any([signal, AbortSignal.timeout(opts.sourceTimeoutMs ?? SOURCE_TIMEOUT_MS)]);

  async function ask<T>(url: string, parse: (body: unknown) => T): Promise<{ status: SourceStatus; value: T | null }> {
    try {
      const res = await doFetch(`${url}?${new URLSearchParams({ domain })}`, {
        method: 'GET',
        headers: { Accept: 'application/json', 'User-Agent': MEF_USER_AGENT },
        redirect: 'error',
        signal: limit,
      });
      if (res.status === 429) throw new SourceError('rate_limited');
      if (!res.ok) throw new SourceError('unavailable');
      return { status: 'ok', value: parse(await readJson(res)) };
    } catch (err) {
      signal.throwIfAborted();
      return { status: err instanceof SourceError ? err.failure : 'unavailable', value: null };
    }
  }

  // Hudson Rock no dice a qué dominio corresponde su respuesta. Para un subdominio, un cero podría ser
  // falso y un dato podría ser del dominio principal, que no está verificado: solo se consulta este último.
  const isRoot = registrableDomain(domain) === domain;
  const notQueried = { status: 'not_queried' as const, value: null };
  const [xon, hudson] = await Promise.all([
    enabled.includes('xposedornot') ? ask(XPOSEDORNOT_URL, (body) => parseBreaches(body, domain)) : notQueried,
    enabled.includes('hudsonrock') && isRoot ? ask(HUDSON_ROCK_URL, parseInfostealers) : notQueried,
  ]);
  // Sin ninguna respuesta no hay conclusión posible: mejor un error que un "verde" falso.
  if (xon.status !== 'ok' && hudson.status !== 'ok') throw new Error('breach_sources_unavailable');

  const data: SensorEData = {
    sources: { xposedornot: xon.status, hudsonrock: hudson.status },
    breaches: xon.value,
    infostealers: hudson.value,
  };
  const findings = buildFindings(data, enabled);
  return { risk: maxRisk(findings.map((f) => f.risk)), findings, data };
}

function finding(code: string, risk: RiskLevel, evidence: string[]): Finding {
  return { code: `e.${code}`, risk, evidence, whyItMattersKey: `mef.why.e.${code}` };
}

function buildFindings({ sources, breaches, infostealers }: SensorEData, enabled: readonly BreachSource[]): Finding[] {
  const findings: Finding[] = [];
  if (breaches && breaches.count > 0) {
    const evidence = breaches.items.map((b) => (b.year ? `${b.name} (${b.year})` : b.name));
    if (breaches.unnamed > 0) evidence.push(`${breaches.unnamed} sin nombre mostrable`);
    const passwords = breaches.items.some((b) => b.dataTypes.includes('password'));
    findings.push(passwords ? finding('breaches.passwords', 'high', evidence) : finding('breaches.known', 'medium', evidence));
  }
  if (infostealers) {
    const last = (month: string | null) => (month ? [`Último caso: ${month}`] : []);
    const { employees, users, lastEmployeeMonth, lastUserMonth } = infostealers;
    if (employees > 0) findings.push(finding('infostealers.employees', 'high', [`Empleados afectados: ${employees}`, ...last(lastEmployeeMonth)]));
    if (users > 0) findings.push(finding('infostealers.users', 'medium', [`Usuarios afectados: ${users}`, ...last(lastUserMonth)]));
  }
  // Una fuente apagada a propósito no es un dato faltante.
  const missing = enabled.filter((s) => sources[s] !== 'ok');
  if (missing.length > 0) {
    findings.push(finding('source.incomplete', 'low', missing.map((s) => `Sin datos de ${BREACH_SOURCE_CREDITS[s].name}`)));
  }
  return findings;
}

export function createSensorE(opts: SensorEOptions = {}): Sensor<SensorEData> {
  return {
    id: 'E',
    name: 'external_breaches',
    isApplicable: ({ mode }) => mode === 'verified_full' && enabledBreachSources(opts.env).length > 0,
    run: ({ domain, signal }) => queryBreachSources(domain, signal, enabledBreachSources(opts.env), opts),
  };
}

export const sensorE = createSensorE();
