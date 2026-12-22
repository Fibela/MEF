/**
 * Sensor B — Detector de typosquatting y suplantación (100 % propio · pasivo).
 *
 * Genera de forma determinista entre 15 y 25 variantes del dominio (omisión de letra,
 * intercambio de caracteres adyacentes, homóglifos ASCII básicos y TLDs alternativos) y
 * resuelve A y MX de cada una en paralelo. Solo hace consultas DNS: nunca abre conexiones
 * HTTP hacia las variantes, así que no hay superficie SSRF.
 *
 * Salida: qué variantes están activas y cuáles pueden recibir/enviar correo.
 * No devuelve IPs ni pasos de remediación.
 */
import { createSystemDns, isNoData, type MefDns } from '../dns';
import { maxRisk } from '../risk';
import type { Finding, RiskLevel, Sensor, SensorOutput } from '../types';

export type VariantTechnique = 'omission' | 'transposition' | 'homoglyph' | 'tld' | 'repetition' | 'hyphenation';

export interface Variant {
  domain: string;
  technique: VariantTechnique;
}

export interface VariantCheck extends Variant {
  /** Tiene registros A o MX. */
  active: boolean;
  hasA: boolean;
  /** Tiene MX utilizable (no MX nulo): puede recibir correo y suele usarse para phishing. */
  hasMx: boolean;
  /** Comparte IPs o servidores MX con el dominio objetivo: probablemente es del mismo titular. */
  sharesInfrastructure: boolean;
  /** Alguna consulta falló (timeout/SERVFAIL): el resultado de esta variante no es concluyente. */
  lookupFailed: boolean;
}

export interface SensorBData {
  generated: number;
  checked: VariantCheck[];
  activeCount: number;
  mailCapableCount: number;
  sharedInfrastructureCount: number;
  failedCount: number;
}

export const MIN_VARIANTS = 15;
export const MAX_VARIANTS = 25;
/** TLDs alternativos que pide la especificación (mercado México). */
export const ALT_TLDS = ['com', 'com.mx', 'mx', 'net'] as const;
/** TLDs de relleno, solo para nombres cortos que no alcanzan el mínimo con las otras técnicas. */
export const FILLER_TLDS = ['org', 'co', 'info', 'io', 'biz', 'app'] as const;

/** Sufijos de dos niveles más comunes; sin depender de la Public Suffix List completa. */
const TWO_LEVEL_SUFFIXES = new Set([
  'com.mx', 'org.mx', 'net.mx', 'edu.mx', 'gob.mx',
  'co.uk', 'org.uk', 'com.br', 'com.ar', 'com.co', 'com.pe', 'com.es', 'co.jp', 'com.au',
]);

/** Homóglifos ASCII básicos (secuencia original → sustituto visualmente similar). */
const HOMOGLYPHS: Array<[string, string]> = [
  ['o', '0'], ['0', 'o'], ['l', '1'], ['i', '1'], ['1', 'l'], ['i', 'l'], ['l', 'i'],
  ['m', 'rn'], ['rn', 'm'], ['w', 'vv'], ['vv', 'w'], ['e', '3'], ['a', '4'], ['s', '5'],
  ['g', 'q'], ['q', 'g'], ['b', '6'], ['cl', 'd'], ['d', 'cl'],
];

const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/** Separa "empresa.com.mx" en { label: "empresa", suffix: "com.mx", prefix: "" }. */
export function splitDomain(domain: string): { prefix: string; label: string; suffix: string } {
  const parts = domain.split('.');
  const last2 = parts.slice(-2).join('.');
  const suffixLen = parts.length >= 3 && TWO_LEVEL_SUFFIXES.has(last2) ? 2 : 1;
  const suffix = parts.slice(-suffixLen).join('.');
  const label = parts[parts.length - suffixLen - 1] ?? '';
  const prefix = parts.slice(0, parts.length - suffixLen - 1).join('.');
  return { prefix, label, suffix };
}

function uniqueBy<T>(items: T[], key: (t: T) => string): T[] {
  const seen = new Set<string>();
  return items.filter((t) => (seen.has(key(t)) ? false : (seen.add(key(t)), true)));
}

/** Intercala listas para que el recorte a MAX_VARIANTS mantenga variedad de técnicas. */
function roundRobin<T>(lists: T[][]): T[] {
  const out: T[] = [];
  for (let i = 0; lists.some((l) => i < l.length); i++) for (const l of lists) if (i < l.length) out.push(l[i]!);
  return out;
}

/**
 * Genera variantes deterministas del dominio. Para dominios cuyo nombre es punycode (IDN)
 * solo se varía el TLD: mutar "xn--..." produce nombres sin sentido.
 */
export function generateVariants(domain: string, max = MAX_VARIANTS): Variant[] {
  const { prefix, label, suffix } = splitDomain(domain);
  const build = (l: string, s = suffix) => [prefix, l, s].filter(Boolean).join('.');
  const isIdn = label.startsWith('xn--');

  const tld: Variant[] = ALT_TLDS.filter((t) => t !== suffix).map((t) => ({ domain: build(label, t), technique: 'tld' }));

  const omission: Variant[] = [];
  const transposition: Variant[] = [];
  const homoglyph: Variant[] = [];
  const repetition: Variant[] = [];
  const hyphenation: Variant[] = [];
  if (!isIdn) {
    for (let i = 0; i < label.length; i++) {
      omission.push({ domain: build(label.slice(0, i) + label.slice(i + 1)), technique: 'omission' });
      repetition.push({ domain: build(label.slice(0, i + 1) + label[i] + label.slice(i + 1)), technique: 'repetition' });
    }
    for (let i = 1; i < label.length; i++) {
      if (label[i - 1] !== '-' && label[i] !== '-') {
        hyphenation.push({ domain: build(`${label.slice(0, i)}-${label.slice(i)}`), technique: 'hyphenation' });
      }
    }
    for (let i = 0; i < label.length - 1; i++) {
      if (label[i] === label[i + 1]) continue;
      transposition.push({
        domain: build(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2)),
        technique: 'transposition',
      });
    }
    for (const [from, to] of HOMOGLYPHS) {
      for (let i = label.indexOf(from); i !== -1; i = label.indexOf(from, i + 1)) {
        homoglyph.push({ domain: build(label.slice(0, i) + to + label.slice(i + from.length)), technique: 'homoglyph' });
      }
    }
  }

  // Las de TLD primero (riesgo de marca más directo); luego se intercalan las de typo.
  // Repetición y guion van al final: solo entran cuando el nombre es corto y faltan variantes
  // (y al final TLDs de relleno; con nombres de una letra el mínimo de 15 puede no alcanzarse).
  const fillerTld: Variant[] = FILLER_TLDS.filter((t) => t !== suffix).map((t) => ({ domain: build(label, t), technique: 'tld' }));
  const ordered = [
    ...tld,
    ...roundRobin([omission, transposition, homoglyph]),
    ...roundRobin([repetition, hyphenation]),
    ...fillerTld,
  ];
  return uniqueBy(ordered, (v) => v.domain)
    .filter((v) => v.domain !== domain && v.domain.split('.').every((l) => LABEL_RE.test(l)))
    .slice(0, max);
}

// ---------- resolución ----------

type Lookup<T> = { value: T; failed: false } | { value: null; failed: boolean };

async function lookup<T>(p: Promise<T>): Promise<Lookup<T>> {
  try {
    return { value: await p, failed: false };
  } catch (err) {
    return { value: null, failed: !isNoData(err) };
  }
}

const normHost = (h: string) => h.toLowerCase().replace(/\.$/, '');

function usableMx(records: Array<{ exchange: string }> | null): string[] {
  return (records ?? []).map((r) => normHost(r.exchange)).filter((h) => h !== '' && h !== '.');
}

async function checkVariant(
  dns: MefDns,
  v: Variant,
  target: { ips: Set<string>; mx: Set<string> },
): Promise<VariantCheck> {
  const [a, mx] = await Promise.all([lookup(dns.resolve4(v.domain)), lookup(dns.resolveMx(v.domain))]);
  const ips = a.value ?? [];
  const mxHosts = usableMx(mx.value);
  const hasA = ips.length > 0;
  const hasMx = mxHosts.length > 0;
  const sharesInfrastructure =
    ips.some((ip) => target.ips.has(ip)) || mxHosts.some((h) => target.mx.has(h));
  return {
    ...v,
    active: hasA || hasMx,
    hasA,
    hasMx,
    sharesInfrastructure,
    lookupFailed: a.failed || mx.failed,
  };
}

function finding(code: string, risk: RiskLevel, evidence: string[]): Finding {
  return { code: `b.${code}`, risk, evidence, whyItMattersKey: `mef.why.b.${code}` };
}

export async function analyzeTyposquatting(domain: string, dns: MefDns): Promise<SensorOutput<SensorBData>> {
  const variants = generateVariants(domain);

  // Infraestructura del dominio objetivo, para no alarmar por variantes del mismo titular.
  const [targetA, targetMx] = await Promise.all([lookup(dns.resolve4(domain)), lookup(dns.resolveMx(domain))]);
  const target = { ips: new Set(targetA.value ?? []), mx: new Set(usableMx(targetMx.value)) };

  const checked = await Promise.all(variants.map((v) => checkVariant(dns, v, target)));
  const failedCount = checked.filter((c) => c.lookupFailed).length;
  // Si el DNS no respondió para ninguna variante, no hay conclusión fiable.
  if (checked.length > 0 && failedCount === checked.length) throw new Error('dns_lookup_failed');

  const foreign = checked.filter((c) => c.active && !c.sharesInfrastructure);
  const mailCapable = foreign.filter((c) => c.hasMx);
  const webOnly = foreign.filter((c) => !c.hasMx);
  const shared = checked.filter((c) => c.active && c.sharesInfrastructure);

  const findings: Finding[] = [];
  if (mailCapable.length) {
    findings.push(finding('lookalike.mail_capable', 'high', mailCapable.map((c) => `${c.domain} (${c.technique}): MX activo`)));
  }
  if (webOnly.length) {
    findings.push(finding('lookalike.active', 'medium', webOnly.map((c) => `${c.domain} (${c.technique}): resuelve`)));
  }
  if (shared.length) {
    findings.push(finding('lookalike.same_owner', 'low', shared.map((c) => `${c.domain}: comparte infraestructura con ${domain}`)));
  }
  if (failedCount > 0) {
    findings.push(finding('lookup.partial', 'low', [`${failedCount} de ${checked.length} variantes sin respuesta DNS`]));
  }

  return {
    risk: maxRisk(findings.map((f) => f.risk)),
    findings,
    data: {
      generated: variants.length,
      checked,
      activeCount: checked.filter((c) => c.active).length,
      mailCapableCount: mailCapable.length,
      sharedInfrastructureCount: shared.length,
      failedCount,
    },
  };
}

export interface SensorBOptions {
  /** Inyecta un DNS (tests). Si no se da, se crea uno nativo por ejecución, cancelable por el runner. */
  dns?: MefDns;
  dnsServers?: string[];
}

export function createSensorB(opts: SensorBOptions = {}): Sensor<SensorBData> {
  return {
    id: 'B',
    name: 'typosquatting',
    run: ({ domain, signal }) =>
      analyzeTyposquatting(domain, opts.dns ?? createSystemDns({ signal, servers: opts.dnsServers })),
  };
}

export const sensorB = createSensorB();
