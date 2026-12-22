/**
 * VerificationStore sobre la API REST de Supabase, sin dependencias.
 * Solo para el servidor: la llave de servicio nunca debe llegar al navegador.
 */
import type { FetchLike } from './sensors/sensorD';
import type { VerificationStore } from './verification';

export interface SupabaseStoreOptions {
  url: string;
  serviceKey: string;
  fetch?: FetchLike;
  timeoutMs?: number;
}

interface Row {
  domain: string;
  txt_token: string;
  verified_at: string | null;
  expires_at: string;
}

export function createSupabaseVerificationStore(opts: SupabaseStoreOptions): VerificationStore {
  const doFetch: FetchLike = opts.fetch ?? ((url, init) => fetch(url, init));
  const endpoint = `${opts.url.replace(/\/+$/, '')}/rest/v1/mef_domain_verifications`;

  async function call(query: Record<string, string>, init: RequestInit): Promise<Response> {
    let res: Response;
    try {
      res = await doFetch(`${endpoint}?${new URLSearchParams(query)}`, {
        ...init,
        headers: { ...init.headers, apikey: opts.serviceKey, Authorization: `Bearer ${opts.serviceKey}` },
        signal: AbortSignal.timeout(opts.timeoutMs ?? 5_000),
      });
    } catch {
      throw new Error('verification_store_unavailable');
    }
    if (!res.ok) throw new Error('verification_store_unavailable');
    return res;
  }

  return {
    async get(domain) {
      const res = await call(
        { select: 'domain,txt_token,verified_at,expires_at', domain: `eq.${domain}`, limit: '1' },
        { method: 'GET' },
      );
      const row = ((await res.json()) as Row[])[0];
      if (!row?.verified_at) return null;
      return {
        domain: row.domain,
        txtToken: row.txt_token,
        verifiedAt: new Date(row.verified_at),
        expiresAt: new Date(row.expires_at),
      };
    },
    async save(row) {
      await call(
        { on_conflict: 'domain' },
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Prefer: 'resolution=merge-duplicates,return=minimal' },
          body: JSON.stringify({
            domain: row.domain,
            txt_token: row.txtToken,
            verified_at: row.verifiedAt.toISOString(),
            expires_at: row.expiresAt.toISOString(),
          }),
        },
      );
    },
  };
}
