import { describe, expect, it } from 'vitest';
import { createSupabaseVerificationStore } from '../supabaseStore';

function setup(status: number, body: unknown) {
  const calls: Array<{ url: URL; init: RequestInit }> = [];
  const store = createSupabaseVerificationStore({
    url: 'https://proj.supabase.co/', serviceKey: 'k',
    fetch: async (url, init) => { calls.push({ url: new URL(url), init }); return new Response(body === null ? null : JSON.stringify(body), { status }); },
  });
  return { store, calls };
}

describe('createSupabaseVerificationStore', () => {
  it('lee una verificación por dominio', async () => {
    const { store, calls } = setup(200, [{ domain: 'a.com', txt_token: 't', verified_at: '2026-01-01T00:00:00Z', expires_at: '2026-04-01T00:00:00Z' }]);
    expect(await store.get('a.com')).toEqual({
      domain: 'a.com', txtToken: 't', verifiedAt: new Date('2026-01-01T00:00:00Z'), expiresAt: new Date('2026-04-01T00:00:00Z'),
    });
    expect(calls[0]!.url.pathname).toBe('/rest/v1/mef_domain_verifications');
    expect(calls[0]!.url.searchParams.get('domain')).toBe('eq.a.com');
  });

  it('devuelve null sin fila o sin verified_at', async () => {
    expect(await setup(200, []).store.get('a.com')).toBeNull();
    expect(await setup(200, [{ domain: 'a.com', txt_token: 't', verified_at: null, expires_at: '2026-04-01T00:00:00Z' }]).store.get('a.com')).toBeNull();
  });

  it('guarda con upsert por dominio y solo columnas sin PII', async () => {
    const { store, calls } = setup(201, null);
    const d = new Date('2026-01-01T00:00:00Z');
    await store.save({ domain: 'a.com', txtToken: 't', verifiedAt: d, expiresAt: d });
    expect(calls[0]!.url.searchParams.get('on_conflict')).toBe('domain');
    expect(calls[0]!.init.method).toBe('POST');
    expect(new Headers(calls[0]!.init.headers).get('prefer')).toContain('resolution=merge-duplicates');
    expect(JSON.parse(calls[0]!.init.body as string)).toEqual({ domain: 'a.com', txt_token: 't', verified_at: d.toISOString(), expires_at: d.toISOString() });
  });

  it('un error HTTP lanza un mensaje genérico', async () => {
    const { store } = setup(500, { message: 'detalle interno' });
    await expect(store.get('a.com')).rejects.toThrow(/^verification_store_unavailable$/);
  });
});
