/**
 * Sensor A — Correo, Dominio y Reputación (100 % propio · pasivo).
 *
 * Solo consulta registros DNS públicos: MX, TXT (SPF), _dmarc y listas negras DNSBL.
 * No guarda ni devuelve direcciones de correo: las URIs rua/ruf de DMARC se reducen a un booleano.
 * No incluye pasos de remediación.
 */
import { createSystemDns, isNoData, type MefDns } from '../dns';
import { registrableDomain } from '../domain';
import { maxRisk } from '../risk';
import type { Finding, RiskLevel, Sensor, SensorOutput } from '../types';
import { isBlockedIp } from '../validator';

export type SpoofingStatus = 'suplantable' | 'parcial' | 'protegido';
export type BlacklistStatus = 'limpio' | 'listado' | 'indeterminado';
export type SpfStrength = 'missing' | 'invalid' | 'permissive' | 'neutral' | 'softfail' | 'strict' | 'delegated';
export type DmarcPolicy = 'none' | 'quarantine' | 'reject';

export interface SpfInfo {
  present: boolean;
  recordCount: number;
  strength: SpfStrength;
  /** Mecanismo final ("-all", "~all", "?all", "+all") o null. */
  allMechanism: string | null;
  /** Cantidad estimada de mecanismos que generan consultas DNS (límite RFC 7208: 10). */
  lookupMechanisms: number;
}

export interface DmarcInfo {
  present: boolean;
  recordCount: number;
  policy: DmarcPolicy | null;
  subdomainPolicy: DmarcPolicy | null;
  pct: number;
  /** Solo indica si hay reportes configurados; nunca se exponen las direcciones. */
  hasAggregateReports: boolean;
}

export interface DnsblCheck {
  list: string;
  target: 'domain' | 'mail_ip';
  /** IP del servidor de correo (infraestructura pública), su nombre si no tiene IPv4, o el dominio. */
  subject: string;
  /** null = no se pudo determinar (error del resolvedor o acceso denegado por la lista). */
  listed: boolean | null;
}

export interface SensorAData {
  mx: { hosts: string[]; nullMx: boolean; lookupFailed: boolean };
  spf: SpfInfo;
  /** inheritedFrom: dominio principal del que un subdominio hereda la política, o null si es propia. */
  dmarc: DmarcInfo & { inheritedFrom: string | null };
  spoofing: SpoofingStatus;
  blacklist: { status: BlacklistStatus; checks: DnsblCheck[] };
}

export const DOMAIN_BLOCKLISTS = ['dbl.spamhaus.org', 'multi.surbl.org'] as const;
export const IP_BLOCKLISTS = ['zen.spamhaus.org'] as const;
/**
 * Nombre de prueba que cada lista responde siempre como "listado". Si no lo hace, el resolvedor
 * no llega a la lista (p. ej. 8.8.8.8 devuelve NXDOMAIN) y un "no listado" no significa nada.
 */
export const DNSBL_TEST_POINTS: Record<string, string> = {
  'zen.spamhaus.org': '2.0.0.127',
  'dbl.spamhaus.org': 'dbltest.com',
  'multi.surbl.org': 'test.surbl.org',
};
const MAX_MX_HOSTS = 5;
const MAX_MAIL_IPS = 8;

// ---------- parsing ----------

function joinTxt(records: string[][]): string[] {
  return records.map((chunks) => chunks.join(''));
}

export function parseSpf(txt: string[]): SpfInfo {
  const records = txt.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  if (records.length === 0) {
    return { present: false, recordCount: 0, strength: 'missing', allMechanism: null, lookupMechanisms: 0 };
  }
  const terms = records[0]!.trim().split(/\s+/).slice(1).map((t) => t.toLowerCase());
  const lookupMechanisms = terms.filter((t) => /^[+\-~?]?(include:|a\b|a:|a\/|mx\b|mx:|mx\/|ptr|exists:)|^redirect=/.test(t)).length;
  const all = terms.find((t) => /^[+\-~?]?all$/.test(t)) ?? null;
  const allMechanism = all ? (/^[+\-~?]/.test(all) ? all : `+${all}`) : null;
  let strength: SpfStrength;
  if (records.length > 1) strength = 'invalid'; // RFC 7208: más de un registro = permerror
  else if (allMechanism === '-all') strength = 'strict';
  else if (allMechanism === '~all') strength = 'softfail';
  else if (allMechanism === '?all') strength = 'neutral';
  else if (allMechanism === '+all') strength = 'permissive';
  else if (terms.some((t) => t.startsWith('redirect='))) strength = 'delegated';
  else strength = 'neutral'; // sin "all": el resultado por defecto es neutral
  return { present: true, recordCount: records.length, strength, allMechanism, lookupMechanisms };
}

function toPolicy(v: string | undefined): DmarcPolicy | null {
  const p = v?.trim().toLowerCase();
  return p === 'none' || p === 'quarantine' || p === 'reject' ? p : null;
}

export function parseDmarc(txt: string[]): DmarcInfo {
  const records = txt.filter((t) => /^v=dmarc1\s*(;|$)/i.test(t.trim()));
  const empty: DmarcInfo = { present: false, recordCount: records.length, policy: null, subdomainPolicy: null, pct: 100, hasAggregateReports: false };
  if (records.length !== 1) return empty; // 0 o varios registros = sin política efectiva (RFC 7489 §6.6.3)
  const tags = new Map<string, string>();
  for (const part of records[0]!.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) tags.set(part.slice(0, i).trim().toLowerCase(), part.slice(i + 1).trim());
  }
  const policy = toPolicy(tags.get('p'));
  if (!policy) return { ...empty, recordCount: 1 };
  const pctRaw = Number(tags.get('pct') ?? '100');
  const pct = Number.isFinite(pctRaw) ? Math.min(100, Math.max(0, Math.round(pctRaw))) : 100;
  return {
    present: true,
    recordCount: 1,
    policy,
    subdomainPolicy: toPolicy(tags.get('sp')) ?? policy,
    pct,
    hasAggregateReports: /mailto:/i.test(tags.get('rua') ?? ''),
  };
}

export function classifySpoofing(spf: SpfInfo, dmarc: DmarcInfo): SpoofingStatus {
  const spfOk = spf.strength === 'strict' || spf.strength === 'softfail' || spf.strength === 'delegated';
  const dmarcEnforced = dmarc.present && dmarc.policy !== 'none' && dmarc.pct === 100;
  if (dmarcEnforced && spfOk) return 'protegido';
  if (!dmarc.present) return 'suplantable';
  if (dmarc.policy === 'none' && !spfOk) return 'suplantable';
  return 'parcial';
}

// ---------- DNSBL ----------

function reverseIpv4(ip: string): string {
  return ip.split('.').reverse().join('.');
}

/**
 * Interpreta la respuesta A de una DNSBL. Las listas usan direcciones especiales para
 * avisar de errores o de acceso denegado (p. ej. consultas desde resolvedores públicos):
 * esas se tratan como "indeterminado", nunca como listado.
 */
export function interpretDnsblAnswer(list: string, answers: string[]): boolean | null {
  if (answers.length === 0) return false;
  const verdicts = answers.map((a) => {
    if (!a.startsWith('127.')) return null; // respuesta secuestrada por el resolvedor
    if (list.endsWith('spamhaus.org') && (a.startsWith('127.255.255.') || a === '127.0.1.255')) return null;
    if (list === 'multi.surbl.org' && a === '127.0.0.1') return null;
    return true;
  });
  if (verdicts.some((v) => v === true)) return true;
  return null;
}

async function queryDnsbl(dns: MefDns, list: string, name: string): Promise<boolean | null> {
  try {
    return interpretDnsblAnswer(list, await dns.resolve4(name));
  } catch (err) {
    return isNoData(err) ? false : null;
  }
}

async function collectMailIps(dns: MefDns, hosts: string[]): Promise<{ ips: string[]; unresolved: string[] }> {
  const lists = await Promise.all(
    hosts.slice(0, MAX_MX_HOSTS).map(async (host) => ({ host, ips: await dns.resolve4(host).catch(() => [] as string[]) })),
  );
  const ips = [...new Set(lists.flatMap((l) => l.ips))].filter((ip) => !isBlockedIp(ip)).slice(0, MAX_MAIL_IPS);
  return { ips, unresolved: lists.filter((l) => l.ips.length === 0).map((l) => l.host) };
}

/** Descarta los "no listado" de las listas que no reconocen su propio punto de prueba. */
async function discardUnreachableLists(dns: MefDns, checks: DnsblCheck[]): Promise<DnsblCheck[]> {
  const lists = [...new Set(checks.map((c) => c.list))];
  const reachable = new Map(
    await Promise.all(
      lists.map(async (l) => [l, (await queryDnsbl(dns, l, `${DNSBL_TEST_POINTS[l]}.${l}`)) === true] as const),
    ),
  );
  return checks.map((c) => (c.listed === false && !reachable.get(c.list) ? { ...c, listed: null } : c));
}

// ---------- sensor ----------

const isNxDomain = (err: unknown) => (err as { code?: string } | null)?.code === 'ENOTFOUND';

async function txtOrEmpty(dns: MefDns, name: string): Promise<{ txt: string[]; failed: boolean; nx: boolean }> {
  try {
    return { txt: joinTxt(await dns.resolveTxt(name)), failed: false, nx: false };
  } catch (err) {
    return { txt: [], failed: !isNoData(err), nx: isNxDomain(err) };
  }
}

function finding(code: string, risk: RiskLevel, evidence: string[]): Finding {
  return { code: `a.${code}`, risk, evidence, whyItMattersKey: `mef.why.a.${code}` };
}

/** Política DMARC propia o, si un subdominio no publica ninguna, la que hereda del dominio principal. */
async function effectiveDmarc(domain: string, own: string[], dns: MefDns): Promise<SensorAData['dmarc']> {
  const dmarc = parseDmarc(own);
  const parent = registrableDomain(domain);
  if (dmarc.recordCount > 0 || parent === domain) return { ...dmarc, inheritedFrom: null };
  const res = await txtOrEmpty(dns, `_dmarc.${parent}`);
  if (res.failed) throw new Error('dns_lookup_failed');
  const inherited = parseDmarc(res.txt);
  if (!inherited.present) return { ...dmarc, inheritedFrom: null };
  return { ...inherited, policy: inherited.subdomainPolicy, inheritedFrom: parent };
}

export async function analyzeDomainMail(domain: string, dns: MefDns): Promise<SensorOutput<SensorAData>> {
  const [mxRes, rootTxt, dmarcTxt] = await Promise.all([
    dns.resolveMx(domain).then(
      (r) => ({ records: r, failed: false, nx: false }),
      (err) => ({ records: [], failed: !isNoData(err), nx: isNxDomain(err) }),
    ),
    txtOrEmpty(dns, domain),
    txtOrEmpty(dns, `_dmarc.${domain}`),
  ]);

  // Si el DNS falló (no "no existe"), no se puede concluir nada fiable.
  if (rootTxt.failed || dmarcTxt.failed) throw new Error('dns_lookup_failed');
  // NXDOMAIN en el ápice: el dominio no existe (o el resolvedor no responde). No se emiten conclusiones.
  if (mxRes.nx && rootTxt.nx) throw new Error('domain_not_found');

  const sortedMx = [...mxRes.records].sort((a, b) => a.priority - b.priority);
  const nullMx = sortedMx.length === 1 && (sortedMx[0]!.exchange === '' || sortedMx[0]!.exchange === '.');
  const hosts = nullMx ? [] : sortedMx.map((m) => m.exchange.toLowerCase().replace(/\.$/, '')).filter(Boolean);

  const spf = parseSpf(rootTxt.txt);
  const dmarc = await effectiveDmarc(domain, dmarcTxt.txt, dns);
  const spoofing = classifySpoofing(spf, dmarc);

  // Listas negras: dominio + IPs públicas de los MX.
  const { ips: mailIps, unresolved } = await collectMailIps(dns, hosts);
  const rawChecks: DnsblCheck[] = await Promise.all([
    ...DOMAIN_BLOCKLISTS.map(async (list) => ({
      list,
      target: 'domain' as const,
      subject: domain,
      listed: await queryDnsbl(dns, list, `${domain}.${list}`),
    })),
    ...mailIps.flatMap((ip) =>
      IP_BLOCKLISTS.map(async (list) => ({
        list,
        target: 'mail_ip' as const,
        subject: ip,
        listed: await queryDnsbl(dns, list, `${reverseIpv4(ip)}.${list}`),
      })),
    ),
  ]);
  // Servidores de correo sin IPv4 (solo IPv6 o sin resolver): no se comprobó su reputación.
  for (const host of unresolved) {
    for (const list of IP_BLOCKLISTS) rawChecks.push({ list, target: 'mail_ip', subject: host, listed: null });
  }
  const checks = await discardUnreachableLists(dns, rawChecks);
  const blacklistStatus: BlacklistStatus = checks.some((c) => c.listed === true)
    ? 'listado'
    : checks.every((c) => c.listed === false)
      ? 'limpio'
      : 'indeterminado';

  // Hallazgos: qué falla + evidencia resumida. Sin recetas.
  const findings: Finding[] = [];
  if (!dmarc.present) {
    findings.push(finding(dmarc.recordCount > 1 ? 'dmarc.multiple' : 'dmarc.missing', 'high', [
      dmarc.recordCount > 1 ? `_dmarc.${domain}: ${dmarc.recordCount} registros DMARC` : `_dmarc.${domain}: sin política DMARC válida`,
    ]));
  } else {
    if (dmarc.policy === 'none') findings.push(finding('dmarc.monitor_only', 'medium', [
      dmarc.inheritedFrom ? `política none heredada de _dmarc.${dmarc.inheritedFrom}` : 'p=none',
    ]));
    if (dmarc.policy !== 'none' && dmarc.pct < 100) findings.push(finding('dmarc.partial_pct', 'medium', [`pct=${dmarc.pct}`]));
    if (dmarc.policy !== 'none' && dmarc.subdomainPolicy === 'none') findings.push(finding('dmarc.subdomains_unprotected', 'medium', ['sp=none']));
  }

  if (spf.strength === 'missing') findings.push(finding('spf.missing', 'high', [`${domain}: sin registro SPF`]));
  else if (spf.strength === 'invalid') findings.push(finding('spf.multiple', 'high', [`${domain}: ${spf.recordCount} registros SPF`]));
  else if (spf.strength === 'permissive') findings.push(finding('spf.permissive', 'critical', ['+all']));
  else if (spf.strength === 'neutral') findings.push(finding('spf.neutral', 'medium', [spf.allMechanism ?? 'sin mecanismo all']));
  if (spf.present && spf.lookupMechanisms > 10) {
    findings.push(finding('spf.too_many_lookups', 'medium', [`${spf.lookupMechanisms} mecanismos con consulta DNS (límite 10)`]));
  }

  if (!mxRes.failed && hosts.length === 0) {
    findings.push(finding(nullMx ? 'mx.null' : 'mx.none', 'low', [nullMx ? 'MX nulo (RFC 7505)' : `${domain}: sin registros MX`]));
  }

  const listed = checks.filter((c) => c.listed === true);
  if (listed.length) {
    findings.push(finding('blacklist.listed', 'high', listed.map((c) => `${c.subject} en ${c.list}`)));
  } else if (blacklistStatus === 'indeterminado') {
    findings.push(finding('blacklist.indeterminate', 'low', checks.filter((c) => c.listed === null).map((c) => `${c.list}: sin respuesta válida`)));
  }

  const floor: RiskLevel = spoofing === 'suplantable' ? 'high' : spoofing === 'parcial' ? 'medium' : 'low';
  const risk = maxRisk([floor, ...findings.map((f) => f.risk)]);

  return {
    risk,
    findings,
    data: {
      mx: { hosts: hosts.slice(0, MAX_MX_HOSTS), nullMx, lookupFailed: mxRes.failed },
      spf,
      dmarc,
      spoofing,
      blacklist: { status: blacklistStatus, checks },
    },
  };
}

export interface SensorAOptions {
  /** Inyecta un DNS (tests). Si no se da, se crea uno nativo por ejecución, cancelable por el runner. */
  dns?: MefDns;
  /** Resolvedor propio para DNSBL; Spamhaus rechaza consultas desde resolvedores públicos. */
  dnsServers?: string[];
}

export function createSensorA(opts: SensorAOptions = {}): Sensor<SensorAData> {
  return {
    id: 'A',
    name: 'mail_domain_reputation',
    run: ({ domain, signal }) =>
      analyzeDomainMail(domain, opts.dns ?? createSystemDns({ signal, servers: opts.dnsServers })),
  };
}

export const sensorA = createSensorA();
