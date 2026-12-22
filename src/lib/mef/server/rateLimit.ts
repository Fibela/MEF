/** Límite de peticiones por IP. La IP se convierte en un hash con secreto antes de guardarse. */
import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';
import { createSupabaseCall } from '../supabaseRest';
import type { SupabaseOptions } from '../supabaseRest';

export interface RateRule {
  action: string;
  limit: number;
  windowSeconds: number;
}

export const SCAN_RULE: RateRule = { action: 'scan', limit: 5, windowSeconds: 900 };
/** Más holgado: publicar un TXT tarda y es normal reintentar. */
export const VERIFY_RULE: RateRule = { action: 'verify', limit: 10, windowSeconds: 900 };

export interface RateDecision {
  allowed: boolean;
  /** Segundos hasta que se reinicia la ventana. */
  retryAfter: number;
}

export interface RateLimiter {
  consume(rule: RateRule, client: string): Promise<RateDecision>;
}

/**
 * IP del solicitante. En Vercel estas cabeceras las escribe la plataforma y el cliente no puede falsearlas;
 * detrás de otro proxy hay que confirmar que también las sobrescribe.
 * Una IPv6 se reduce a su /64, que es lo que recibe un solo usuario.
 */
export function clientId(headers: Headers): string {
  const ip = (headers.get('x-real-ip') ?? headers.get('x-forwarded-for')?.split(',')[0] ?? '').trim().toLowerCase();
  if (isIP(ip) !== 6) return isIP(ip) === 4 ? ip : 'unknown';
  if (ip.startsWith('::ffff:') && ip.includes('.')) return ip.slice(7);
  const [head = '', tail = ''] = ip.split('%')[0]!.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const full = ip.includes('::') ? [...h, ...Array<string>(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
  return `${full.slice(0, 4).map((p) => parseInt(p, 16).toString(16)).join(':')}::/64`;
}

export function createMemoryRateLimiter(now: () => number = Date.now): RateLimiter {
  const windows = new Map<string, { hits: number; expires: number }>();
  return {
    async consume(rule, client) {
      const key = `${rule.action}:${client}`;
      let w = windows.get(key);
      if (!w || w.expires <= now()) windows.set(key, (w = { hits: 0, expires: now() + rule.windowSeconds * 1000 }));
      w.hits++;
      return { allowed: w.hits <= rule.limit, retryAfter: Math.max(1, Math.ceil((w.expires - now()) / 1000)) };
    },
  };
}

/** Convierte la IP en 64 caracteres hexadecimales con un secreto del servidor. */
export type HashClient = (client: string) => string;

export function createSupabaseRateLimiter(opts: SupabaseOptions, hashClient?: HashClient): RateLimiter {
  const call = createSupabaseCall(opts, 'rate_limiter_unavailable');
  return {
    async consume(rule, client) {
      const hash = hashClient?.(client) ?? createHmac('sha256', opts.serviceKey).update(`mef-rate:v1:${client}`).digest('hex');
      const res = await call('rpc/mef_consume_rate_limit', {}, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ p_key: `${rule.action}:${hash}`, p_limit: rule.limit, p_window_seconds: rule.windowSeconds }),
      });
      const row = ((await res.json()) as Array<{ allowed: boolean; retry_after: number }>)[0];
      if (typeof row?.allowed !== 'boolean') throw new Error('rate_limiter_unavailable');
      return { allowed: row.allowed, retryAfter: row.retry_after };
    },
  };
}
