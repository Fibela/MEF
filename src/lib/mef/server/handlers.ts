/**
 * API del MEF como funciones estándar Request → Response: sirven en Vercel Functions y en Next.js.
 * Necesitan el runtime de Node.js (node:dns, node:net), no Edge.
 *
 * La llave de acceso viaja solo en el cuerpo del POST: nunca en la URL, donde quedaría en los registros.
 */
import type { MefDns } from '../dns';
import { stripWww } from '../domain';
import { toSummary } from '../report';
import type { MefReport, ReportSummary } from '../report';
import { runMefScan } from '../scan';
import type { ScanMode, Sensor } from '../types';
import { normalizeDomain } from '../validator';
import { authorizeVerifiedScan, confirmDomainVerification, createChallenge } from '../verification';
import type { VerificationStore } from '../verification';
import { clientId, SCAN_RULE, VERIFY_RULE } from './rateLimit';
import type { RateLimiter, RateRule } from './rateLimit';
import type { ScanCache } from './scanCache';

export interface MefServerDeps {
  sensors: Sensor[];
  dns: Pick<MefDns, 'resolveTxt'>;
  verifications: VerificationStore;
  scans: ScanCache;
  limiter: RateLimiter;
  now?: () => number;
}

/** Códigos con texto en mef.error.*. */
export type ApiErrorCode =
  | 'invalid_request' | 'invalid_domain' | 'domain_not_found' | 'method_not_allowed' | 'rate_limited' | 'unavailable';

const MAX_BODY_CHARS = 2_000;

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return Response.json(body, {
    status,
    headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers },
  });
}

const fail = (error: ApiErrorCode, status: number, extra: object = {}, headers?: Record<string, string>) =>
  json({ error, ...extra }, status, headers);

interface Input {
  domain: string;
  accessKey?: string;
}

/** Exige POST con JSON: así un formulario de otro sitio no puede llamar a la API. */
async function readInput(req: Request): Promise<Input | Response> {
  if (req.method !== 'POST') return fail('method_not_allowed', 405, {}, { Allow: 'POST' });
  if (!/^application\/json\b/i.test(req.headers.get('content-type') ?? '')) return fail('invalid_request', 415);
  if (Number(req.headers.get('content-length') ?? 0) > MAX_BODY_CHARS) return fail('invalid_request', 413);
  let body: unknown;
  try {
    const raw = await req.text();
    if (raw.length > MAX_BODY_CHARS) return fail('invalid_request', 413);
    body = JSON.parse(raw);
  } catch {
    return fail('invalid_request', 400);
  }
  const { domain: input, accessKey } = (body ?? {}) as Record<string, unknown>;
  const domain = normalizeDomain(input);
  if (!domain) return fail('invalid_domain', 400);
  if (accessKey !== undefined && typeof accessKey !== 'string') return fail('invalid_request', 400);
  return { domain: stripWww(domain), ...(accessKey ? { accessKey } : {}) };
}

/** Si el contador no responde se rechaza la petición: sin límite no se escanea. */
async function limit(deps: MefServerDeps, rule: RateRule, req: Request): Promise<Response | null> {
  try {
    const { allowed, retryAfter } = await deps.limiter.consume(rule, clientId(req.headers));
    return allowed ? null : fail('rate_limited', 429, { retryAfter }, { 'Retry-After': String(retryAfter) });
  } catch {
    return fail('unavailable', 503);
  }
}

export function createHandlers(deps: MefServerDeps) {
  const now = deps.now ?? Date.now;
  const reply = (summary: ReportSummary, verification: MefReport['verification'], at: Date, cached: boolean) =>
    json({ ...summary, verification, scannedAt: at.toISOString(), cached } satisfies MefReport);

  return {
    /** POST { domain, accessKey? } → MefReport */
    async scan(req: Request): Promise<Response> {
      const input = await readInput(req);
      if (input instanceof Response) return input;
      const { domain, accessKey } = input;

      // El modo se decide antes de mirar la caché: un resultado completo exige la llave en cada consulta.
      let verification: MefReport['verification'] = 'not_requested';
      if (accessKey) {
        const auth = await authorizeVerifiedScan({ domain, accessKey, dns: deps.dns, store: deps.verifications, now });
        verification = auth.authorized ? 'verified' : auth.reason;
      }
      const mode: ScanMode = verification === 'verified' ? 'verified_full' : 'public_passive';
      const hit = await deps.scans.get(domain, mode, 'full').catch(() => null);
      if (hit) return reply(hit.summary, verification, hit.createdAt, true);

      // Solo los escaneos nuevos cuentan para el límite.
      const limited = await limit(deps, SCAN_RULE, req);
      if (limited) {
        // Sin cupo para repetirlo, un resultado parcial reciente sirve más que un rechazo.
        const partial = limited.status === 429 ? await deps.scans.get(domain, mode, 'partial').catch(() => null) : null;
        return partial ? reply(partial.summary, verification, partial.createdAt, true) : limited;
      }

      const result = await runMefScan({
        domain, accessKey, dns: deps.dns, store: deps.verifications, sensors: deps.sensors,
      });
      if (!result) return fail('invalid_domain', 400);
      if (result.results.some((r) => r.error === 'domain_not_found')) return fail('domain_not_found', 404);

      const summary = toSummary(result);
      // Un resultado parcial se guarda, pero solo se entrega a quien agotó el límite: con cupo se vuelve a escanear.
      if (summary.coverage !== 'none') await deps.scans.save(summary).catch(() => undefined);
      return reply(summary, result.verification, new Date(now()), false);
    },

    /** POST { domain } → reto TXT y llave de acceso. No guarda nada. */
    async challenge(req: Request): Promise<Response> {
      const input = await readInput(req);
      if (input instanceof Response) return input;
      const challenge = createChallenge(input.domain);
      return challenge ? json(challenge) : fail('invalid_domain', 400);
    },

    /** POST { domain, accessKey } → { status, expiresAt? } */
    async verify(req: Request): Promise<Response> {
      const input = await readInput(req);
      if (input instanceof Response) return input;
      if (!input.accessKey) return fail('invalid_request', 400);
      const limited = await limit(deps, VERIFY_RULE, req);
      if (limited) return limited;
      const result = await confirmDomainVerification({
        domain: input.domain, accessKey: input.accessKey, dns: deps.dns, store: deps.verifications, now,
      });
      return json(result);
    },
  };
}

export type MefHandlers = ReturnType<typeof createHandlers>;
