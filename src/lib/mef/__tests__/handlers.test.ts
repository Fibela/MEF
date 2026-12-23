import { describe, expect, it } from 'vitest';
import type { MefReport } from '../report';
import { createHandlers } from '../server/handlers';
import { createMemoryRateLimiter } from '../server/rateLimit';
import { createMemoryScanCache, SCAN_CACHE_TTL_MS } from '../server/scanCache';
import type { Sensor } from '../types';
import type { VerificationChallenge } from '../verification';
import { memoryStore } from './memoryStore';

const D = 'empresa.com';
const post = (body: unknown, ip = '203.0.113.9') => new Request('https://x/', {
  method: 'POST', headers: { 'content-type': 'application/json', 'x-real-ip': ip }, body: JSON.stringify(body),
});

function setup(fail: { error?: string; partial?: boolean } = {}) {
  let clock = 1_800_000_000_000;
  const now = () => clock;
  const runs: string[] = [];
  const txt = new Map<string, string>();
  const sensors: Sensor[] = [
    { id: 'A', name: 'a', run: async ({ domain, mode }) => {
      runs.push(`${domain}:${mode}`);
      if (fail.error) throw new Error(fail.error);
      return { risk: 'medium', findings: [], data: null };
    } },
    { id: 'C', name: 'c', isApplicable: ({ mode }) => mode === 'verified_full', run: async () => ({ risk: 'critical', findings: [], data: { web: 'reachable', checked: 7, exposedCount: 1 } }) },
    { id: 'D', name: 'd', isApplicable: () => fail.partial !== undefined, run: async () => {
      if (fail.partial) throw new Error('github_rate_limited');
      return { risk: 'low', findings: [], data: null };
    } },
  ];
  const api = createHandlers({
    sensors, now, verifications: memoryStore(), scans: createMemoryScanCache(now), limiter: createMemoryRateLimiter(now),
    dns: { resolveTxt: async (h) => (txt.has(h) ? [[txt.get(h)!]] : []) },
  });
  const verified = async () => {
    const c = (await (await api.challenge(post({ domain: D }))).json()) as VerificationChallenge;
    txt.set(D, c.txtValue);
    expect(await (await api.verify(post({ domain: D, accessKey: c.accessKey }))).json()).toMatchObject({ status: 'verified' });
    return c.accessKey;
  };
  return { api, runs, txt, verified, advance: (ms: number) => { clock += ms; } };
}
const report = async (r: Response) => (await r.json()) as MefReport;

describe('scan', () => {
  it('escanea, quita "www." y sirve de caché durante 24 h', async () => {
    const s = setup();
    expect(await report(await s.api.scan(post({ domain: 'www.Empresa.com' })))).toMatchObject({ domain: D, mode: 'public_passive', cached: false, overallRisk: 'medium' });
    expect(await report(await s.api.scan(post({ domain: D })))).toMatchObject({ cached: true });
    s.advance(SCAN_CACHE_TTL_MS + 1);
    expect(await report(await s.api.scan(post({ domain: D })))).toMatchObject({ cached: false });
    expect(s.runs).toHaveLength(2);
  });

  it('permite 5 escaneos por IP cada 15 minutos; la caché no cuenta', async () => {
    const s = setup();
    for (let i = 0; i < 5; i++) expect((await s.api.scan(post({ domain: `d${i}.com` }))).status).toBe(200);
    const blocked = await s.api.scan(post({ domain: 'otro.com' }));
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get('retry-after')).toBe('900');
    expect((await s.api.scan(post({ domain: 'd0.com' }))).status).toBe(200);
    expect((await s.api.scan(post({ domain: 'otro.com' }, '203.0.113.10'))).status).toBe(200);
    s.advance(900_000);
    expect((await s.api.scan(post({ domain: 'nuevo.com' }))).status).toBe(200);
  });

  it('un resultado completo guardado nunca se sirve sin la llave', async () => {
    const s = setup();
    const accessKey = await s.verified();
    expect(await report(await s.api.scan(post({ domain: D, accessKey })))).toMatchObject({ mode: 'verified_full', overallRisk: 'critical', verification: 'verified' });
    const anon = await report(await s.api.scan(post({ domain: D })));
    expect(anon).toMatchObject({ mode: 'public_passive', overallRisk: 'medium' });
    expect(anon.sensors.find((x) => x.sensor === 'C')!.status).toBe('skipped');
    const wrong = await report(await s.api.scan(post({ domain: D, accessKey: 'A'.repeat(43) })));
    expect(wrong).toMatchObject({ mode: 'public_passive', verification: 'not_verified' });
    expect(await report(await s.api.scan(post({ domain: D, accessKey })))).toMatchObject({ mode: 'verified_full', cached: true });
    s.txt.clear();
    expect(await report(await s.api.scan(post({ domain: D, accessKey })))).toMatchObject({ mode: 'public_passive', verification: 'txt_not_found' });
  });

  it('no guarda un escaneo en el que nada terminó', async () => {
    const s = setup({ error: 'dns_lookup_failed' });
    expect(await report(await s.api.scan(post({ domain: D })))).toMatchObject({ overallRisk: null, coverage: 'none', cached: false });
    await s.api.scan(post({ domain: D }));
    expect(s.runs).toHaveLength(2);
  });

  it('sin cupo entrega el resultado parcial reciente en vez del 429; con cupo vuelve a escanear', async () => {
    const fail = { partial: true };
    const s = setup(fail);
    expect(await report(await s.api.scan(post({ domain: D })))).toMatchObject({ coverage: 'partial', cached: false });
    expect(await report(await s.api.scan(post({ domain: D })))).toMatchObject({ coverage: 'partial', cached: false });
    for (let i = 0; i < 3; i++) await s.api.scan(post({ domain: `d${i}.com` }));

    const blocked = await s.api.scan(post({ domain: D }));
    expect(blocked.status).toBe(200);
    expect(await report(blocked)).toMatchObject({ domain: D, coverage: 'partial', cached: true });
    expect(s.runs).toHaveLength(5);
    expect((await s.api.scan(post({ domain: 'otro.com' }))).status).toBe(429);

    fail.partial = false;
    expect(await report(await s.api.scan(post({ domain: D }, '203.0.113.10')))).toMatchObject({ coverage: 'full', cached: false });
    expect(await report(await s.api.scan(post({ domain: D })))).toMatchObject({ coverage: 'full', cached: true });
  });

  it('un parcial verificado nunca se entrega sin la llave', async () => {
    const s = setup({ partial: true });
    const accessKey = await s.verified();
    await s.api.scan(post({ domain: D, accessKey }));
    for (let i = 0; i < 4; i++) await s.api.scan(post({ domain: `d${i}.com` }));
    expect((await s.api.scan(post({ domain: D }))).status).toBe(429);
    expect(await report(await s.api.scan(post({ domain: D, accessKey })))).toMatchObject({ mode: 'verified_full', cached: true });
  });

  it('distingue el dominio inexistente', async () => {
    const res = await setup({ error: 'domain_not_found' }).api.scan(post({ domain: D }));
    expect([res.status, await res.json()]).toEqual([404, { error: 'domain_not_found' }]);
  });

  it('si el contador falla, no escanea', async () => {
    const s = setup();
    const api = createHandlers({
      sensors: [{ id: 'A', name: 'a', run: async () => { throw new Error('no debe correr'); } }],
      dns: { resolveTxt: async () => [] }, verifications: memoryStore(), scans: createMemoryScanCache(),
      limiter: { consume: async () => { throw new Error('rate_limiter_unavailable'); } },
    });
    expect((await api.scan(post({ domain: D }))).status).toBe(503);
    expect(s.runs).toEqual([]);
  });
});

describe('entrada', () => {
  it.each([
    ['GET', new Request('https://x/'), 405],
    ['formulario', new Request('https://x/', { method: 'POST', body: new URLSearchParams({ domain: D }) }), 415],
    ['JSON roto', new Request('https://x/', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{' }), 400],
    ['null', post(null), 400],
    ['correo', post({ domain: 'ana@empresa.com' }), 400],
    ['IP', post({ domain: '10.0.0.1' }), 400],
    ['llave que no es texto', post({ domain: D, accessKey: {} }), 400],
    ['cuerpo enorme', post({ domain: D, accessKey: 'a'.repeat(3000) }), 413],
  ])('rechaza %s', async (_n, req, status) => {
    expect((await setup().api.scan(req)).status).toBe(status);
  });

  it('las respuestas no se guardan en cachés intermedias', async () => {
    const s = setup();
    for (const r of [await s.api.challenge(post({ domain: D })), await s.api.scan(post({ domain: D }))]) {
      expect(r.headers.get('cache-control')).toBe('no-store');
    }
  });
});
