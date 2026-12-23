import { describe, expect, it } from 'vitest';
import { REPORT_VERSION } from '../report';
import type { ReportSummary } from '../report';
import { clientId, createSupabaseRateLimiter, SCAN_RULE } from '../server/rateLimit';
import { createSupabaseScanCache } from '../server/scanCache';

const summary: ReportSummary = { v: REPORT_VERSION, domain: 'a.com', mode: 'public_passive', overallRisk: 'low', coverage: 'full', sensors: [] };

function fake(body: unknown, status = 200) {
  const calls: Array<{ url: URL; body: unknown }> = [];
  return {
    calls,
    opts: {
      url: 'https://p.supabase.co', serviceKey: 'k',
      fetch: async (url: string, init: RequestInit) => {
        calls.push({ url: new URL(url), body: init.body ? JSON.parse(init.body as string) : null });
        return new Response(body === null ? null : JSON.stringify(body), { status });
      },
    },
  };
}

describe('clientId', () => {
  it.each([
    [{ 'x-real-ip': '203.0.113.9' }, '203.0.113.9'],
    [{ 'x-forwarded-for': '203.0.113.9, 10.0.0.1' }, '203.0.113.9'],
    [{ 'x-real-ip': '::ffff:203.0.113.9' }, '203.0.113.9'],
    [{ 'x-real-ip': '2001:db8:1:2:aaaa::1' }, '2001:db8:1:2::/64'],
    [{ 'x-real-ip': '2001:0DB8:1:2::9' }, '2001:db8:1:2::/64'],
    [{ 'x-real-ip': '2001:db8::1' }, '2001:db8:0:0::/64'],
    [{ 'x-real-ip': 'basura' }, 'unknown'],
    [{}, 'unknown'],
  ])('%j → %s', (h, expected) => expect(clientId(new Headers(h as Record<string, string>))).toBe(expected));
});

describe('límite en Supabase', () => {
  it('envía un hash, nunca la IP', async () => {
    const f = fake([{ allowed: false, retry_after: 42 }]);
    expect(await createSupabaseRateLimiter(f.opts).consume(SCAN_RULE, '203.0.113.9')).toEqual({ allowed: false, retryAfter: 42 });
    expect(f.calls[0]!.url.pathname).toBe('/rest/v1/rpc/mef_consume_rate_limit');
    expect(f.calls[0]!.body).toEqual({ p_key: expect.stringMatching(/^scan:[0-9a-f]{64}$/), p_limit: 5, p_window_seconds: 900 });
    expect(JSON.stringify(f.calls)).not.toContain('203.0.113.9');
  });
  it('una respuesta inesperada es un fallo, no un permiso', async () => {
    await expect(createSupabaseRateLimiter(fake([]).opts).consume(SCAN_RULE, 'x')).rejects.toThrow('rate_limiter_unavailable');
    await expect(createSupabaseRateLimiter(fake({}, 500).opts).consume(SCAN_RULE, 'x')).rejects.toThrow('rate_limiter_unavailable');
  });
});

describe('caché en Supabase', () => {
  it('filtra por dominio, modo y antigüedad', async () => {
    const f = fake([{ summary_json: summary, created_at: '2026-12-22T00:00:00Z' }]);
    const hit = await createSupabaseScanCache(f.opts, () => Date.parse('2026-12-22T01:00:00Z')).get('a.com', 'public_passive', 'full');
    expect(hit).toEqual({ summary, createdAt: new Date('2026-12-22T00:00:00Z') });
    expect(Object.fromEntries(f.calls[0]!.url.searchParams)).toMatchObject({
      domain: 'eq.a.com', scan_mode: 'eq.public_passive', created_at: 'gt.2026-12-21T01:00:00.000Z', limit: '1',
      'summary_json->>coverage': 'eq.full',
    });
  });
  it('un resultado parcial se pide aparte y solo dura 15 minutos', async () => {
    const f = fake([]);
    await createSupabaseScanCache(f.opts, () => Date.parse('2026-12-22T01:00:00Z')).get('a.com', 'public_passive', 'partial');
    expect(Object.fromEntries(f.calls[0]!.url.searchParams)).toMatchObject({
      created_at: 'gt.2026-12-22T00:45:00.000Z', 'summary_json->>coverage': 'eq.partial',
    });
  });
  it('ignora versiones anteriores del informe y respuestas vacías', async () => {
    expect(await createSupabaseScanCache(fake([{ summary_json: { ...summary, v: 0 }, created_at: '2026-12-22T00:00:00Z' }]).opts).get('a.com', 'public_passive', 'full')).toBeNull();
    expect(await createSupabaseScanCache(fake([]).opts).get('a.com', 'public_passive', 'full')).toBeNull();
  });
  it('guarda solo las columnas de mef_scans', async () => {
    const f = fake(null, 201);
    await createSupabaseScanCache(f.opts).save(summary);
    expect(f.calls[0]!.body).toEqual({ domain: 'a.com', scan_mode: 'public_passive', overall_risk: 'low', summary_json: summary });
  });
});
