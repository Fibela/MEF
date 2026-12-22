/**
 * VerificationStore sobre la API REST de Supabase, sin dependencias.
 * Solo para el servidor: la llave de servicio nunca debe llegar al navegador.
 */
import { createSupabaseCall } from './supabaseRest';
import type { SupabaseOptions } from './supabaseRest';
import type { VerificationStore } from './verification';

export type SupabaseStoreOptions = SupabaseOptions;

interface Row {
  domain: string;
  txt_token: string;
  verified_at: string | null;
  expires_at: string;
}

export function createSupabaseVerificationStore(opts: SupabaseStoreOptions): VerificationStore {
  const call = createSupabaseCall(opts, 'verification_store_unavailable');
  const table = 'mef_domain_verifications';

  return {
    async get(domain) {
      const res = await call(
        table,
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
        table,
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
