/** Cliente mínimo de la API REST de Supabase. Solo para el servidor: usa la llave de servicio. */
import type { FetchLike } from './sensors/sensorD';

export interface SupabaseOptions {
  url: string;
  serviceKey: string;
  fetch?: FetchLike;
  timeoutMs?: number;
}

export type SupabaseCall = (path: string, query: Record<string, string>, init: RequestInit) => Promise<Response>;

/** Cualquier fallo se reduce a errorCode: ni el cuerpo de la respuesta ni la llave llegan al registro. */
export function createSupabaseCall(opts: SupabaseOptions, errorCode: string): SupabaseCall {
  const doFetch: FetchLike = opts.fetch ?? ((url, init) => fetch(url, init));
  const base = `${opts.url.replace(/\/+$/, '')}/rest/v1/`;
  return async (path, query, init) => {
    const qs = new URLSearchParams(query).toString();
    let res: Response;
    try {
      res = await doFetch(`${base}${path}${qs && `?${qs}`}`, {
        ...init,
        headers: { ...init.headers, apikey: opts.serviceKey, Authorization: `Bearer ${opts.serviceKey}` },
        signal: AbortSignal.timeout(opts.timeoutMs ?? 5_000),
      });
    } catch {
      throw new Error(errorCode);
    }
    if (!res.ok) throw new Error(errorCode);
    return res;
  };
}
