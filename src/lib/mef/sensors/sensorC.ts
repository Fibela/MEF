/**
 * Sensor C — Archivos sensibles expuestos. Solo en modo verified_full (dominio verificado §5).
 *
 * Es el único sensor que toca el sitio del cliente, y lo hace de forma acotada:
 *  - 7 rutas fijas, una petición a la vez y con pausa entre ellas.
 *  - HEAD primero; luego GET de 512 bytes como máximo si HEAD dio 200 o un rechazo (404, 405…), porque
 *    hay servidores que no atienden HEAD. Sin GET tras una redirección ajena, un 5xx o un 429.
 *  - Solo el dominio verificado y su "www", a IPs públicas validadas y fijadas (anti-SSRF).
 *
 * Un 200 no basta: el contenido debe tener la firma del tipo de archivo; si no, es un soft-404.
 * La salida son conteos por categoría. El contenido se compara en memoria y se descarta: nunca se
 * devuelve, guarda ni registra, y tampoco la ruta. No incluye pasos de remediación.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import { createSystemDns, isNoData } from '../dns';
import type { MefDns } from '../dns';
import { httpProbe } from '../httpProbe';
import type { HttpProbe, ProbeResponse } from '../httpProbe';
import { maxRisk } from '../risk';
import type { Finding, RiskLevel, Sensor, SensorOutput } from '../types';
import { assertPublicHost } from '../validator';

export type ExposureCategory = 'credentials' | 'database' | 'backup' | 'source_code' | 'diagnostics';

const CATEGORY_RISK: Record<ExposureCategory, RiskLevel> = {
  credentials: 'critical',
  database: 'critical',
  backup: 'critical',
  source_code: 'high',
  diagnostics: 'medium',
};

interface SensitiveFile {
  path: string;
  category: ExposureCategory;
  /** Comprueba la firma mínima en los primeros 512 bytes. */
  matches(body: Buffer, contentType: string): boolean;
}

// ---------- firmas ----------

const text = (body: Buffer) => body.toString('utf8').replace(/^\uFEFF/, '').trimStart();
const looksLikeHtml = (s: string) => /^<(?!\?php)/i.test(s);
/** Tipos que ningún archivo de texto de la lista tendría: delatan una respuesta genérica. */
const WRONG_TEXT_TYPE = /^(?:image|audio|video|font)\/|^(?:text|application)\/(?:css|json|javascript|xml)\b|\+(?:json|xml)\b/i;

/** La firma se busca en texto que no sea HTML ni tenga un Content-Type incompatible. */
const textFile = (test: (s: string) => boolean) => (body: Buffer, contentType: string) => {
  const s = text(body);
  return !WRONG_TEXT_TYPE.test(contentType) && !looksLikeHtml(s) && test(s);
};

/**
 * Con la primera clave en mayúsculas basta esa línea. En minúscula `clave=valor` también lo cumplen el
 * JavaScript y las consultas de URL, así que se exige que todas las líneas completas tengan esa forma.
 */
const ENV_LINE = /^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]+=(?:"[^"]*"|'[^']*'|[^\s;(){}<>]*)(?:\s+#.*)?$/;
const QUERY_STRING = /^\w+=[^:/]*&\w+=/;
const isEnv = textFile((s) => {
  const lines = s.split(/\r?\n/);
  // Un cuerpo de 512 bytes viene cortado: su última línea puede estar incompleta.
  if (Buffer.byteLength(s) >= 500 && lines.length > 1) lines.pop();
  const pairs = lines.map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  const first = pairs[0];
  if (first === undefined) return false;
  if (/^(?:export\s+)?[A-Z_][A-Z0-9_]+\s*=/.test(first)) return true;
  return pairs.every((l) => ENV_LINE.test(l) && !QUERY_STRING.test(l));
});
const isGitHead = textFile((s) => /^ref: refs\/heads\/\S/.test(s) || /^(?:[0-9a-f]{40}|[0-9a-f]{64})\s*$/.test(s));
const isSqlDump = textFile(
  (s) =>
    /^(?:--|\/\*)[^\n]*\b(?:dump|mysql|mariadb|postgresql|phpmyadmin)\b/im.test(s) ||
    /^\/\*M?!\d{5,}/m.test(s) ||
    /^(?:CREATE\s+(?:TABLE|DATABASE|SCHEMA)|DROP\s+(?:TABLE|DATABASE)|INSERT\s+INTO|LOCK\s+TABLES|BEGIN\s+TRANSACTION)\b/im.test(s),
);
const isWpConfig = textFile((s) => /^<\?php/i.test(s) && /WordPress|wp-config|\bDB_(?:NAME|USER|PASSWORD|HOST)\b/.test(s));
const isZip = (body: Buffer) => {
  const magic = body.subarray(0, 4).toString('latin1');
  return magic === 'PK\x03\x04' || magic === 'PK\x05\x06';
};
/** El título de phpinfo() queda después del byte 512; su encabezado y estilos fijos sí caben. */
const isPhpInfo = (body: Buffer, contentType: string) => {
  const s = text(body);
  return (
    /^text\/html\b/i.test(contentType) &&
    (/<title>(?:PHP [\d.]+\S* - )?phpinfo\(\)/i.test(s) ||
      (s.includes('"DTD/xhtml1-transitional.dtd"') && /body \{background-color: #f{3,6}; color: #(?:222|000000);/.test(s)))
  );
};

/** Ordenadas por gravedad: si se agota el tiempo, lo más importante ya se revisó. */
export const SENSITIVE_FILES: readonly SensitiveFile[] = [
  { path: '/.env', category: 'credentials', matches: isEnv },
  { path: '/wp-config.php.bak', category: 'credentials', matches: isWpConfig },
  { path: '/backup.sql', category: 'database', matches: isSqlDump },
  { path: '/db.sql', category: 'database', matches: isSqlDump },
  { path: '/backup.zip', category: 'backup', matches: isZip },
  { path: '/.git/HEAD', category: 'source_code', matches: isGitHead },
  { path: '/phpinfo.php', category: 'diagnostics', matches: isPhpInfo },
];

// ---------- sensor ----------

export interface SensorCData {
  /** none: el dominio no publica un sitio web (sin A/AAAA). */
  web: 'reachable' | 'none';
  exposedCount: number;
  exposedByCategory: Partial<Record<ExposureCategory, number>>;
  /** Rutas con resultado concluyente. */
  checked: number;
  /** Rutas que no se pudieron evaluar (5xx, 429, límite de tiempo…). */
  inconclusive: number;
  /** Respuestas 200 descartadas por no tener la firma del archivo. */
  soft404: number;
}

export interface SensorCOptions {
  /** Inyecta DNS y HTTP (tests). */
  dns?: Pick<MefDns, 'resolve4' | 'resolve6'>;
  probe?: HttpProbe;
  /** Pausa mínima entre peticiones al mismo sitio. */
  minGapMs?: number;
  /** Tiempo total antes de parar y devolver lo que haya; menor que los 8 s del runner. */
  budgetMs?: number;
  requestTimeoutMs?: number;
}

type Outcome = 'exposed' | 'soft404' | 'absent' | 'inconclusive';

const MAX_REDIRECTS = 2;
const isInconclusive = (status: number) => status >= 500 || status === 408 || status === 425 || status === 429;
/** HEAD rechazado de un modo que no dice nada sobre GET. */
const rejectsHead = (status: number) => status === 501 || (status >= 400 && !isInconclusive(status));

function finding(code: string, risk: RiskLevel, evidence: string[]): Finding {
  return { code: `c.${code}`, risk, evidence, whyItMattersKey: `mef.why.c.${code}` };
}

/** Resuelve y valida el host. null = el nombre existe sin direcciones o no existe. */
async function resolvePublic(host: string, dns: Pick<MefDns, 'resolve4' | 'resolve6'>): Promise<string[] | null> {
  let dnsFailed = false;
  const track = (p: Promise<string[]>) =>
    p.catch((err: unknown) => {
      if (!isNoData(err)) dnsFailed = true;
      return [] as string[];
    });
  const check = await assertPublicHost(host, {
    resolve4: (h) => track(dns.resolve4(h)),
    resolve6: (h) => track(dns.resolve6(h)),
  });
  if (check.ok) return check.addresses;
  if (check.reason === 'private_address') throw new Error('blocked_address');
  if (dnsFailed) throw new Error('dns_lookup_failed');
  return null;
}

/** Solo se siguen redirecciones a la misma ruta en el dominio verificado o su "www", en puerto estándar. */
function allowedRedirect(from: URL, location: string | null, domain: string): URL | null {
  if (!location || !URL.canParse(location, from)) return null;
  const to = new URL(location, from);
  const sameSite = to.hostname === domain || to.hostname === `www.${domain}`;
  const web = to.protocol === 'https:' || to.protocol === 'http:';
  return sameSite && web && to.port === '' && !to.username && !to.password && to.pathname === from.pathname ? to : null;
}

export async function scanSensitiveFiles(
  domain: string,
  signal: AbortSignal,
  opts: SensorCOptions = {},
): Promise<SensorOutput<SensorCData>> {
  const dns = opts.dns ?? createSystemDns({ signal });
  const probe = opts.probe ?? httpProbe;
  const minGapMs = opts.minGapMs ?? 100;
  const requestTimeoutMs = opts.requestTimeoutMs ?? 2_000;
  const deadline = Date.now() + (opts.budgetMs ?? 7_000);

  const data: SensorCData = { web: 'reachable', exposedCount: 0, exposedByCategory: {}, checked: 0, inconclusive: 0, soft404: 0 };
  const root = await resolvePublic(domain, dns);
  if (!root) return { risk: 'low', findings: [], data: { ...data, web: 'none' } };

  const hosts = new Map<string, Promise<string[] | null>>([[domain, Promise.resolve(root)]]);
  const addressesFor = (host: string) => {
    let known = hosts.get(host);
    if (!known) hosts.set(host, (known = resolvePublic(host, dns)));
    return known;
  };

  let first = true;
  let throttled = false;
  const request = async (url: URL, method: 'HEAD' | 'GET'): Promise<ProbeResponse> => {
    const addresses = await addressesFor(url.hostname);
    if (!addresses) throw new Error('no_address');
    if (!first) await sleep(minGapMs, undefined, { signal });
    first = false;
    const left = deadline - Date.now();
    if (left <= 0) throw new Error('budget_exhausted');
    const res = await probe(url, { method, addresses, signal, timeoutMs: Math.min(requestTimeoutMs, left) });
    if (res.status === 429) throttled = true;
    return res;
  };

  // HTTPS primero; HTTP solo si el sitio no responde por HTTPS.
  let scheme: 'https' | 'http' | null = null;
  const head = async (path: string): Promise<{ url: URL; res: ProbeResponse }> => {
    const at = (s: 'https' | 'http') => new URL(`${s}://${domain}${path}`);
    if (scheme) return { url: at(scheme), res: await request(at(scheme), 'HEAD') };
    for (const candidate of ['https', 'http'] as const) {
      try {
        const res = await request(at(candidate), 'HEAD');
        scheme = candidate;
        return { url: at(candidate), res };
      } catch {
        signal.throwIfAborted();
      }
    }
    throw new Error('host_unreachable');
  };

  const inspect = async (file: SensitiveFile): Promise<Outcome> => {
    let { url, res } = await head(file.path);
    let got: ProbeResponse | null = null;
    for (let hops = 0; ; hops++) {
      // Un 200 se confirma con GET. Un rechazo también: el 404 de HEAD no garantiza el de GET.
      got = res.status === 200 || rejectsHead(res.status) ? await request(url, 'GET') : null;
      const last = got ?? res;
      if (last.status < 300 || last.status >= 400) break;
      const next = allowedRedirect(url, last.location, domain);
      if (!next) return 'absent';
      if (hops === MAX_REDIRECTS) return 'inconclusive';
      url = next;
      res = await request(url, 'HEAD');
    }
    if (!got) return isInconclusive(res.status) ? 'inconclusive' : 'absent';
    if (got.status !== 200 && got.status !== 206) {
      // HEAD dijo que existe y GET no lo entrega: respuestas contradictorias.
      return res.status === 200 || isInconclusive(got.status) ? 'inconclusive' : 'absent';
    }
    if (file.matches(got.body, got.contentType ?? '')) return 'exposed';
    // Se pidió sin comprimir; si llega comprimido no hay forma de comparar la firma.
    return got.contentEncoding && got.contentEncoding !== 'identity' ? 'inconclusive' : 'soft404';
  };

  for (const [i, file] of SENSITIVE_FILES.entries()) {
    if (throttled || Date.now() >= deadline) {
      data.inconclusive += SENSITIVE_FILES.length - i;
      break;
    }
    let outcome: Outcome;
    try {
      outcome = await inspect(file);
    } catch (err) {
      signal.throwIfAborted();
      // Si ni HTTPS ni HTTP responden, no tiene caso insistir con las demás rutas.
      if (scheme === null) throw err;
      outcome = 'inconclusive';
    }
    if (outcome === 'inconclusive') {
      data.inconclusive++;
      continue;
    }
    data.checked++;
    if (outcome === 'soft404') data.soft404++;
    if (outcome === 'exposed') {
      data.exposedCount++;
      data.exposedByCategory[file.category] = (data.exposedByCategory[file.category] ?? 0) + 1;
    }
  }
  // Sin ninguna ruta evaluada no hay conclusión posible: mejor un error que un "verde" falso.
  if (data.checked === 0) throw new Error('checks_inconclusive');

  const findings = (Object.entries(data.exposedByCategory) as Array<[ExposureCategory, number]>).map(([category, count]) =>
    finding(`exposed.${category}`, CATEGORY_RISK[category], [count === 1 ? '1 archivo accesible públicamente' : `${count} archivos accesibles públicamente`]),
  );
  if (data.inconclusive > 0) {
    findings.push(finding('inconclusive', 'low', [`${data.inconclusive} de ${SENSITIVE_FILES.length} comprobaciones sin respuesta concluyente`]));
  }
  return { risk: maxRisk(findings.map((f) => f.risk)), findings, data };
}

export function createSensorC(opts: SensorCOptions = {}): Sensor<SensorCData> {
  return {
    id: 'C',
    name: 'exposed_files',
    isApplicable: ({ mode }) => mode === 'verified_full',
    run: ({ domain, signal }) => scanSensitiveFiles(domain, signal, opts),
  };
}

export const sensorC = createSensorC();
