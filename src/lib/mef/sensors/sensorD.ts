/**
 * Sensor D — Menciones del dominio en repositorios públicos de GitHub (sin API key obligatoria).
 *
 * Consulta la API pública de búsqueda de repositorios. Sin token permite ~10 búsquedas/min;
 * si existe GITHUB_TOKEN (gratuito) se usa para subir el límite.
 *
 * Cero PII: solo se devuelven conteos agregados. No se exponen nombres de repositorios,
 * cuentas ni contenido. El host es fijo (api.github.com), así que no hay superficie SSRF.
 * No incluye pasos de remediación.
 */
import { maxRisk } from '../risk';
import type { Finding, RiskLevel, Sensor, SensorOutput } from '../types';

export const GITHUB_SEARCH_URL = 'https://api.github.com/search/repositories';
export const MEF_USER_AGENT = 'PremosCorp-MEF-Scanner/1.0';
/** Ventana para considerar que un repositorio tiene actividad reciente. */
export const RECENT_DAYS = 90;
const PAGE_SIZE = 100;

export interface SensorDData {
  /** Total de repositorios públicos que mencionan el dominio (según GitHub). */
  totalCount: number;
  /** GitHub cortó la búsqueda por tiempo: el total puede ser mayor. */
  incomplete: boolean;
  /** Repos analizados para las métricas agregadas (máximo una página de 100). */
  sampled: number;
  /** De la muestra: con push en los últimos RECENT_DAYS días. */
  recentlyPushed: number;
  /** De la muestra: forks (copias que replican la mención). */
  forks: number;
  /** Si la consulta usó token (solo cambia el límite de peticiones). */
  authenticated: boolean;
}

interface GitHubRepoItem {
  fork?: boolean;
  pushed_at?: string | null;
}

interface GitHubSearchResponse {
  total_count?: number;
  incomplete_results?: boolean;
  items?: GitHubRepoItem[];
}

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

/** Frase exacta del dominio en nombre, descripción o README. */
export function buildQuery(domain: string): string {
  return `"${domain}" in:name,description,readme`;
}

function finding(code: string, risk: RiskLevel, evidence: string[]): Finding {
  return { code: `d.${code}`, risk, evidence, whyItMattersKey: `mef.why.d.${code}` };
}

export interface SearchOptions {
  fetch: FetchLike;
  token?: string;
  signal?: AbortSignal;
  now?: () => number;
}

export async function searchGitHubMentions(domain: string, opts: SearchOptions): Promise<SensorOutput<SensorDData>> {
  const params = new URLSearchParams({ q: buildQuery(domain), per_page: String(PAGE_SIZE), sort: 'updated', order: 'desc' });
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': MEF_USER_AGENT,
  };
  const token = opts.token?.trim();
  if (token) headers.Authorization = `Bearer ${token}`;

  let res: Response;
  try {
    res = await opts.fetch(`${GITHUB_SEARCH_URL}?${params}`, { method: 'GET', headers, signal: opts.signal, redirect: 'error' });
  } catch (err) {
    if ((err as { name?: string } | null)?.name === 'AbortError') throw err;
    throw new Error('github_unreachable');
  }

  // Errores genéricos: nunca se propaga el cuerpo de la respuesta ni el token.
  if (res.status === 403 || res.status === 429) {
    const remaining = res.headers.get('x-ratelimit-remaining');
    // El límite secundario de GitHub responde 403, a veces con retry-after y a veces solo con un aviso en el cuerpo.
    const limited =
      res.status === 429 || remaining === '0' || res.headers.has('retry-after') ||
      /rate limit/i.test(await res.text().catch(() => ''));
    throw new Error(limited ? 'github_rate_limited' : 'github_forbidden');
  }
  if (res.status === 401) throw new Error('github_bad_token');
  if (!res.ok) throw new Error('github_unavailable');

  const body = (await res.json()) as GitHubSearchResponse;
  if (typeof body.total_count !== 'number' || !Array.isArray(body.items)) throw new Error('github_bad_response');

  const now = (opts.now ?? Date.now)();
  const cutoff = now - RECENT_DAYS * 86_400_000;
  const items = body.items.slice(0, PAGE_SIZE);
  const recentlyPushed = items.filter((r) => {
    const t = r.pushed_at ? Date.parse(r.pushed_at) : NaN;
    return Number.isFinite(t) && t >= cutoff;
  }).length;
  const forks = items.filter((r) => r.fork === true).length;
  const totalCount = Math.max(0, Math.floor(body.total_count));
  const incomplete = body.incomplete_results === true;

  const findings: Finding[] = [];
  if (totalCount > 0) {
    const evidence = [`${totalCount} repositorios públicos mencionan ${domain}`];
    if (recentlyPushed > 0) evidence.push(`${recentlyPushed} con actividad en los últimos ${RECENT_DAYS} días`);
    if (forks > 0) evidence.push(`${forks} son forks`);
    if (incomplete) evidence.push('búsqueda incompleta: el total puede ser mayor');
    // Una mención no prueba una filtración: el riesgo se queda en "medium" (señal para revisar).
    findings.push(finding('repos.mentions', 'medium', evidence));
  }

  return {
    risk: maxRisk(findings.map((f) => f.risk)),
    findings,
    data: { totalCount, incomplete, sampled: items.length, recentlyPushed, forks, authenticated: Boolean(token) },
  };
}

export interface SensorDOptions {
  /** Inyecta fetch (tests). Por defecto, el fetch global de Node ≥ 20. */
  fetch?: FetchLike;
  /** Token opcional. Si no se pasa, se lee GITHUB_TOKEN en cada ejecución. */
  token?: string;
  now?: () => number;
}

export function createSensorD(opts: SensorDOptions = {}): Sensor<SensorDData> {
  return {
    id: 'D',
    name: 'github_mentions',
    run: ({ domain, signal }) =>
      searchGitHubMentions(domain, {
        fetch: opts.fetch ?? ((url, init) => fetch(url, init)),
        token: opts.token ?? process.env.GITHUB_TOKEN,
        signal,
        now: opts.now,
      }),
  };
}

export const sensorD = createSensorD();
