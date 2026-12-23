/**
 * Sensor B — Detector de typosquatting y suplantación (100 % propio · pasivo).
 *
 * Genera de forma determinista entre 15 y 25 variantes del dominio (omisión de letra,
 * intercambio de caracteres adyacentes, homóglifos ASCII básicos y TLDs alternativos) y
 * resuelve A, AAAA y MX de cada una en paralelo. Solo hace consultas DNS: nunca abre conexiones
 * HTTP hacia las variantes, así que no hay superficie SSRF.
 *
 * Salida: qué variantes están activas y cuáles pueden recibir/enviar correo.
 * No devuelve IPs ni pasos de remediación.
 */
import { createSystemDns, isNoData, type MefDns } from '../dns';
import { registrableDomain, splitDomain } from '../domain';
import { maxRisk } from '../risk';
import { isSharedProviderIp, isSharedProviderMx } from '../sharedProviders';
import type { Finding, RiskLevel, Sensor, SensorOutput } from '../types';

export { splitDomain };

export type VariantTechnique = 'omission' | 'transposition' | 'homoglyph' | 'tld' | 'repetition' | 'hyphenation' | 'brand_root';

export interface Variant {
  domain: string;
  technique: VariantTechnique;
}

export interface VariantCheck extends Variant {
  /** Tiene registros A, AAAA o MX. */
  active: boolean;
  hasA: boolean;
  hasAaaa: boolean;
  /** Tiene MX utilizable (no MX nulo): puede recibir correo y suele usarse para phishing. */
  hasMx: boolean;
  /** Comparte IPs o servidores MX propios con el dominio objetivo: probablemente es del mismo titular. */
  sharesInfrastructure: boolean;
  /**
   * Solo coincide en un proveedor que usan muchos clientes (Google Workspace, Cloudflare, Vercel…),
   * sin correo en otro lado. No prueba ni descarta que sea del mismo titular.
   */
  sharesProviderOnly: boolean;
  /** Alguna consulta falló (timeout/SERVFAIL) o no alcanzó a responder: el resultado de esta variante no es concluyente. */
  lookupFailed: boolean;
}

export interface SensorBData {
  generated: number;
  checked: VariantCheck[];
  activeCount: number;
  mailCapableCount: number;
  sharedInfrastructureCount: number;
  sharedProviderCount: number;
  failedCount: number;
}

export const MIN_VARIANTS = 15;
export const MAX_VARIANTS = 25;
/** TLDs alternativos que pide la especificación (mercado México). */
export const ALT_TLDS = ['com', 'com.mx', 'mx', 'net'] as const;
/** TLDs de relleno, solo para nombres cortos que no alcanzan el mínimo con las otras técnicas. */
export const FILLER_TLDS = ['org', 'co', 'info', 'io', 'biz', 'app'] as const;

/** TLDs que se revisan para cada raíz de marca. */
export const BRAND_TLDS = [...ALT_TLDS, ...FILLER_TLDS, 'dev'] as const;

/** Homóglifos ASCII básicos (secuencia original → sustituto visualmente similar). */
const HOMOGLYPHS: Array<[string, string]> = [
  ['o', '0'], ['0', 'o'], ['l', '1'], ['i', '1'], ['1', 'l'], ['i', 'l'], ['l', 'i'],
  ['m', 'rn'], ['rn', 'm'], ['w', 'vv'], ['vv', 'w'], ['e', '3'], ['a', '4'], ['s', '5'],
  ['g', 'q'], ['q', 'g'], ['b', '6'], ['cl', 'd'], ['d', 'cl'],
];

const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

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
 * solo se varía el TLD: mutar "xn--..." produce nombres sin sentido. De un subdominio se varía el
 * dominio registrable, que es lo que un atacante puede registrar.
 *
 * `brandRoots` agrega nombres de marca más cortos que el dominio ("premos" para premoscorp.com), que
 * ninguna mutación produce. Van aparte de `max` para no desplazar a las demás variantes.
 */
export function generateVariants(domain: string, max = MAX_VARIANTS, opts: { brandRoots?: string[] } = {}): Variant[] {
  const { label, suffix } = splitDomain(domain);
  const build = (l: string, s = suffix) => `${l}.${s}`;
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
  const valid = (v: Variant) => v.domain !== domain && v.domain.split('.').every((l) => LABEL_RE.test(l));
  const base = uniqueBy(ordered, (v) => v.domain).filter(valid).slice(0, max);
  const brand: Variant[] = (opts.brandRoots ?? [])
    .map((r) => r.trim().toLowerCase())
    .filter((r) => LABEL_RE.test(r))
    .flatMap((r) => BRAND_TLDS.map((t) => ({ domain: build(r, t), technique: 'brand_root' as const })));
  return uniqueBy([...base, ...brand.filter(valid)], (v) => v.domain);
}

// ---------- resolución ----------

/** Tiempo total antes de cerrar con lo que haya; menor que los 8 s del runner, que descarta todo. */
export const SENSOR_B_BUDGET_MS = 7_000;

interface Lookup<T> {
  value: T | null;
  failed: boolean;
  /** La consulta seguía pendiente cuando se acabó el tiempo. */
  expired: boolean;
}

/** `deadline` se resuelve con null cuando se acaba el tiempo. */
async function lookup<T>(p: Promise<T>, deadline: Promise<null>): Promise<Lookup<T>> {
  try {
    const done = await Promise.race([p.then((value) => ({ value })), deadline]);
    return done ? { value: done.value, failed: false, expired: false } : { value: null, failed: true, expired: true };
  } catch (err) {
    return { value: null, failed: !isNoData(err), expired: false };
  }
}

interface HostRecords {
  a: Lookup<string[]>;
  aaaa: Lookup<string[]>;
  mx: Lookup<Array<{ exchange: string }>>;
}

async function resolveHost(dns: MefDns, host: string, deadline: Promise<null>): Promise<HostRecords> {
  const [a, aaaa, mx] = await Promise.all([
    lookup(dns.resolve4(host), deadline),
    lookup(dns.resolve6(host), deadline),
    lookup(dns.resolveMx(host), deadline),
  ]);
  return { a, aaaa, mx };
}

const lookups = (r: HostRecords) => [r.a, r.aaaa, r.mx];

const normHost = (h: string) => h.toLowerCase().replace(/\.$/, '');

function usableMx(records: Array<{ exchange: string }> | null): string[] {
  return (records ?? []).map((r) => normHost(r.exchange)).filter((h) => h !== '' && h !== '.');
}

function classifyVariant(
  v: Variant,
  { a, aaaa, mx }: HostRecords,
  target: { ips: Set<string>; mx: Set<string> },
): VariantCheck {
  const ips = [...(a.value ?? []), ...(aaaa.value ?? [])];
  const mxHosts = usableMx(mx.value);
  const hasMx = mxHosts.length > 0;
  const sharedIps = ips.filter((ip) => target.ips.has(ip));
  const sharedMx = mxHosts.filter((h) => target.mx.has(h));
  const sharesInfrastructure =
    sharedIps.some((ip) => !isSharedProviderIp(ip)) || sharedMx.some((h) => !isSharedProviderMx(h));
  const sharesProviderOnly =
    !sharesInfrastructure && sharedIps.length + sharedMx.length > 0 && sharedMx.length === mxHosts.length;
  return {
    ...v,
    active: ips.length > 0 || hasMx,
    hasA: (a.value ?? []).length > 0,
    hasAaaa: (aaaa.value ?? []).length > 0,
    hasMx,
    sharesInfrastructure,
    sharesProviderOnly,
    lookupFailed: a.failed || aaaa.failed || mx.failed,
  };
}

function finding(code: string, risk: RiskLevel, evidence: string[]): Finding {
  return { code: `b.${code}`, risk, evidence, whyItMattersKey: `mef.why.b.${code}` };
}

export async function analyzeTyposquatting(
  domain: string,
  dns: MefDns,
  opts: { brandRoots?: string[]; budgetMs?: number } = {},
): Promise<SensorOutput<SensorBData>> {
  const variants = generateVariants(domain, MAX_VARIANTS, opts);

  // Infraestructura del dominio objetivo, para no alarmar por variantes del mismo titular.
  // De un subdominio cuenta también la del dominio principal, que es donde suele estar el correo.
  const ownHosts = [...new Set([domain, registrableDomain(domain)])];

  // Todo se consulta a la vez: con DNS lento, resolver primero lo propio dejaría sin tiempo a las variantes.
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), opts.budgetMs ?? SENSOR_B_BUDGET_MS);
  });
  const resolveAll = (hosts: string[]) => Promise.all(hosts.map((h) => resolveHost(dns, h, deadline)));
  const [own, records] = await Promise.all([resolveAll(ownHosts), resolveAll(variants.map((v) => v.domain))])
    .finally(() => clearTimeout(timer));

  // Sin ningún dato propio, las variantes del mismo titular saldrían como ajenas: mejor no concluir.
  if (own.flatMap(lookups).every((l) => l.expired)) throw new Error('dns_lookup_failed');
  const target = {
    ips: new Set(own.flatMap((o) => [...(o.a.value ?? []), ...(o.aaaa.value ?? [])])),
    mx: new Set(own.flatMap((o) => usableMx(o.mx.value))),
  };
  const incomplete = [...own, ...records].flatMap(lookups).some((l) => l.expired);

  const checked = variants.map((v, i) => classifyVariant(v, records[i]!, target));
  const failedCount = checked.filter((c) => c.lookupFailed).length;
  // Si el DNS no respondió para ninguna variante, no hay conclusión fiable.
  if (checked.length > 0 && failedCount === checked.length) throw new Error('dns_lookup_failed');

  const foreign = checked.filter((c) => c.active && !c.sharesInfrastructure && !c.sharesProviderOnly);
  const mailCapable = foreign.filter((c) => c.hasMx);
  const webOnly = foreign.filter((c) => !c.hasMx);
  const sameProvider = checked.filter((c) => c.sharesProviderOnly);
  const shared = checked.filter((c) => c.active && c.sharesInfrastructure);

  const findings: Finding[] = [];
  if (mailCapable.length) {
    findings.push(finding('lookalike.mail_capable', 'high', mailCapable.map((c) => `${c.domain} (${c.technique}): MX activo`)));
  }
  if (webOnly.length) {
    findings.push(finding('lookalike.active', 'medium', webOnly.map((c) => `${c.domain} (${c.technique}): resuelve`)));
  }
  if (sameProvider.length) {
    findings.push(finding('lookalike.shared_provider', 'medium', sameProvider.map((c) => `${c.domain} (${c.technique}): usa el mismo proveedor compartido, titular sin confirmar`)));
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
    ...(incomplete ? { incomplete } : {}),
    data: {
      generated: variants.length,
      checked,
      activeCount: checked.filter((c) => c.active).length,
      mailCapableCount: mailCapable.length,
      sharedInfrastructureCount: shared.length,
      sharedProviderCount: sameProvider.length,
      failedCount,
    },
  };
}

export interface SensorBOptions {
  /** Inyecta un DNS (tests). Si no se da, se crea uno nativo por ejecución, cancelable por el runner. */
  dns?: MefDns;
  dnsServers?: string[];
  /** Raíces de marca adicionales. Sin ellas, el sensor se comporta igual que antes. */
  brandRoots?: string[];
  /** Tiempo total antes de devolver un resultado parcial. */
  budgetMs?: number;
}

export function createSensorB(opts: SensorBOptions = {}): Sensor<SensorBData> {
  return {
    id: 'B',
    name: 'typosquatting',
    async run({ domain, signal }) {
      // Al terminar se cancelan las consultas que quedaron pendientes.
      const finished = new AbortController();
      const dns = opts.dns ?? createSystemDns({ signal: AbortSignal.any([signal, finished.signal]), servers: opts.dnsServers });
      try {
        return await analyzeTyposquatting(domain, dns, { brandRoots: opts.brandRoots, budgetMs: opts.budgetMs });
      } finally {
        finished.abort();
      }
    },
  };
}

export const sensorB = createSensorB();
