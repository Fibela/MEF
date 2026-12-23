/**
 * Matriz de escenarios: modalidades, proveedores reales simulados y fallos parciales.
 * Todo pasa por runSensors con los sensores A, B y D reales; solo se simulan DNS y fetch.
 */
import type { MxRecord } from 'node:dns';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { MefDns } from '../dns';
import { runSensors, type ScanResult } from '../runner';
import { createSensorA, type SensorAData } from '../sensors/sensorA';
import { createSensorB, type SensorBData } from '../sensors/sensorB';
import { createSensorD, type FetchLike, type SensorDData } from '../sensors/sensorD';
import type { ScanMode, Sensor, SensorId } from '../types';
import { dnsError, fakeDns, type FakeZone } from './fakeDns';

const D = 'premoscorp.com';
const mx = (...hosts: string[]): MxRecord[] => hosts.map((exchange, i) => ({ exchange, priority: i + 1 }));
const github = (status = 200, body: unknown = { total_count: 0, items: [] }, headers = {}): FetchLike =>
  async () => new Response(JSON.stringify(body), { status, headers });

/** Dominio sano: SPF estricto, DMARC reject y correo propio. */
function healthy(extra: FakeZone = {}, domain = D): FakeZone {
  return {
    mx: { [domain]: mx(`mx.${domain}`), ...extra.mx },
    txt: { [domain]: [['v=spf1 mx -all']], [`_dmarc.${domain}`]: [['v=DMARC1; p=reject']], ...extra.txt },
    a: { [domain]: ['45.60.1.1'], [`mx.${domain}`]: ['45.60.1.2'], ...extra.a },
    aaaa: extra.aaaa,
  };
}

interface ScanOptions { domain?: string; mode?: ScanMode; fetch?: FetchLike; token?: string; dns?: MefDns }
function scan(zone: FakeZone, o: ScanOptions = {}): Promise<ScanResult> {
  const dns = o.dns ?? fakeDns(zone);
  const sensors = [createSensorA({ dns }), createSensorB({ dns }), createSensorD({ fetch: o.fetch ?? github(), token: o.token ?? '' })];
  return runSensors(sensors as Sensor[], o.domain ?? D, o.mode ?? 'public_passive');
}
const get = (r: ScanResult, id: SensorId) => r.results.find((x) => x.sensor === id)!;
const a = (r: ScanResult) => get(r, 'A').data as SensorAData;
const b = (r: ScanResult) => get(r, 'B').data as SensorBData;
const codes = (r: ScanResult, id: SensorId) => get(r, id).findings.map((f) => f.code);

afterEach(() => { vi.useRealTimers(); vi.unstubAllEnvs(); });

describe('modalidades', () => {
  it.each<ScanMode>(['public_passive', 'verified_full'])('%s: dominio sano → A, B y D en ok, cobertura completa', async (mode) => {
    const r = await scan(healthy(), { mode });
    expect(r).toMatchObject({ mode, overallRisk: 'low', coverage: 'full' });
    expect(r.results.map((x) => x.status)).toEqual(['ok', 'ok', 'ok']);
  });

  it('NXDOMAIN: A informa domain_not_found y el escaneo no queda como completo', async () => {
    const r = await scan({});
    expect(get(r, 'A')).toMatchObject({ status: 'error', error: 'domain_not_found', risk: null, light: null });
    expect(r.coverage).toBe('partial');
  });

  it('dominio con solo IPv6: no se confunde con inexistente', async () => {
    const nodata = dnsError('ENODATA');
    const r = await scan({
      mx: { [D]: nodata }, txt: { [D]: nodata }, a: { [D]: nodata }, aaaa: { [D]: ['2606:4700::1'] },
    });
    expect(get(r, 'A').status).toBe('ok');
    expect(codes(r, 'A')).toContain('a.mx.none');
  });

  it('servidor de correo con solo IPv6: la reputación queda indeterminada, no limpia', async () => {
    const z = healthy({ aaaa: { [`mx.${D}`]: ['2606:4700::2'] } });
    delete z.a![`mx.${D}`];
    expect(a(await scan(z)).blacklist.status).toBe('indeterminado');
  });

  it('fallo al resolver la IP del servidor de correo: reputación indeterminada', async () => {
    const r = await scan(healthy({ a: { [`mx.${D}`]: dnsError('ESERVFAIL') } }));
    expect(a(r).blacklist.status).toBe('indeterminado');
  });

  it('variante parecida con solo IPv6 cuenta como activa', async () => {
    const r = await scan(healthy({ aaaa: { 'premoscorp.net': ['2a00:1450::5'] } }));
    expect(b(r).activeCount).toBe(1);
    expect(codes(r, 'B')).toEqual(['b.lookalike.active']);
  });

  it('variante que comparte solo la IPv6 propia → mismo titular', async () => {
    const r = await scan(healthy({ aaaa: { [D]: ['2a00:1450::5'], 'premoscorp.net': ['2a00:1450::5'] } }));
    expect(codes(r, 'B')).toEqual(['b.lookalike.same_owner']);
  });
});

describe('subdominios', () => {
  const S = `mail.${D}`;
  const sub = (dmarc: string) => healthy({ txt: { [S]: [['v=spf1 mx -all']], [`_dmarc.${D}`]: [[dmarc]] }, mx: { [S]: mx(`mx.${D}`) } });

  it.each([
    ['v=DMARC1; p=reject', 'reject', 'protegido'],
    ['v=DMARC1; p=reject; sp=none', 'none', 'parcial'],
    ['v=DMARC1; p=none; sp=reject', 'reject', 'protegido'],
  ])('hereda el DMARC del dominio principal: %s', async (rec, policy, spoofing) => {
    const r = await scan(sub(rec), { domain: S });
    expect(a(r).dmarc).toMatchObject({ present: true, policy, inheritedFrom: D });
    expect(a(r).spoofing).toBe(spoofing);
    expect(codes(r, 'A')).not.toContain('a.dmarc.missing');
  });

  it('su propio DMARC tiene prioridad sobre el heredado', async () => {
    const z = sub('v=DMARC1; p=reject');
    z.txt![`_dmarc.${S}`] = [['v=DMARC1; p=quarantine']];
    expect(a(await scan(z, { domain: S })).dmarc).toMatchObject({ policy: 'quarantine', inheritedFrom: null });
  });

  it('fallo de DNS al buscar el DMARC heredado → error, no "suplantable"', async () => {
    const z = sub('');
    z.txt![`_dmarc.${D}`] = dnsError('ESERVFAIL');
    expect(get(await scan(z, { domain: S }), 'A')).toMatchObject({ status: 'error', error: 'dns_lookup_failed' });
  });

  it('no consulta DMARC en un sufijo público (com.mx)', async () => {
    const dns = fakeDns({ txt: { 'empresa.com.mx': [['v=spf1 -all']] } });
    await scan({}, { dns, domain: 'empresa.com.mx' });
    expect(dns.queries).not.toContain('TXT _dmarc.com.mx');
  });

  it('Sensor B detecta el dominio principal parecido aunque se escanee un subdominio', async () => {
    const z = healthy({ mx: { 'prem0scorp.com': mx('mail.malo.net') } });
    expect(codes(await scan(z, { domain: `www.${D}` }), 'B')).toEqual(['b.lookalike.mail_capable']);
  });
});

describe('proveedores compartidos (Sensor B)', () => {
  const V = 'premoscorp.net';
  it.each([
    ['Google Workspace', { mx: { [D]: mx('aspmx.l.google.com'), [V]: mx('ASPMX.L.GOOGLE.COM.') } }],
    ['Google Workspace (MX único)', { mx: { [D]: mx('smtp.google.com'), [V]: mx('smtp.google.com') } }],
    ['Cloudflare', { a: { [D]: ['104.21.5.5'], [V]: ['104.21.5.5'] } }],
    ['Cloudflare IPv6', { aaaa: { [D]: ['2606:4700:3030::6815:505'], [V]: ['2606:4700:3030::6815:505'] } }],
    ['Vercel', { a: { [D]: ['76.76.21.21'], [V]: ['76.76.21.21'] } }],
    ['Vercel (rango nuevo)', { a: { [D]: ['216.198.79.1'], [V]: ['216.198.79.1'] } }],
  ] as Array<[string, FakeZone]>)('%s: coincidir en el proveedor no prueba mismo titular → medio', async (_n, extra) => {
    const r = await scan(healthy(extra));
    expect(codes(r, 'B')).toEqual(['b.lookalike.shared_provider']);
    expect(get(r, 'B').risk).toBe('medium');
    expect(b(r).sharedInfrastructureCount).toBe(0);
  });

  it('Microsoft 365: el MX es propio de cada cliente, así que coincidir sí indica mismo titular', async () => {
    const host = 'premoscorp-com.mail.protection.outlook.com';
    expect(codes(await scan(healthy({ mx: { [D]: mx(host), [V]: mx(host) } })), 'B')).toEqual(['b.lookalike.same_owner']);
  });

  it('Microsoft 365: MX de otro cliente → alto', async () => {
    const r = await scan(healthy({
      mx: { [D]: mx('premoscorp-com.mail.protection.outlook.com'), [V]: mx('premoscorp-net.mail.protection.outlook.com') },
    }));
    expect(codes(r, 'B')).toEqual(['b.lookalike.mail_capable']);
  });

  it('mismo proveedor web pero correo propio del objetivo → mismo titular', async () => {
    const r = await scan(healthy({ a: { [D]: ['76.76.21.21'], [V]: ['76.76.21.21'] }, mx: { [V]: mx(`mx.${D}`) } }));
    expect(codes(r, 'B')).toEqual(['b.lookalike.same_owner']);
  });

  it('comparte el proveedor web pero su correo está en otro lado → alto', async () => {
    const r = await scan(healthy({ a: { [D]: ['76.76.21.21'], [V]: ['76.76.21.21'] }, mx: { [V]: mx('mail.malo.net') } }));
    expect(codes(r, 'B')).toEqual(['b.lookalike.mail_capable']);
  });
});

describe('listas negras: bloqueo frente a listado real (Sensor A)', () => {
  const ZEN = '2.1.60.45.zen.spamhaus.org';
  const DBL = `${D}.dbl.spamhaus.org`;
  const SURBL = `${D}.multi.surbl.org`;
  const status = async (rec: Record<string, string[] | Error>) => a(await scan(healthy({ a: rec }))).blacklist.status;

  it.each([
    ['ZEN, resolvedor público', ZEN, ['127.255.255.254']],
    ['ZEN, exceso de consultas', ZEN, ['127.255.255.255']],
    ['DBL, resolvedor público', DBL, ['127.255.255.254']],
    ['SURBL, acceso bloqueado', SURBL, ['127.0.0.1']],
    ['ZEN, SERVFAIL', ZEN, dnsError('ESERVFAIL')],
  ] as const)('%s → indeterminado', async (_n, name, ans) =>
    expect(await status({ [name]: ans as string[] | Error })).toBe('indeterminado'));

  it.each([
    ['ZEN (SBL)', ZEN, '127.0.0.2'], ['ZEN (XBL)', ZEN, '127.0.0.4'], ['DBL (phishing)', DBL, '127.0.1.4'], ['SURBL', SURBL, '127.0.0.8'],
  ])('%s → listado', async (_n, name, ip) => expect(await status({ [name]: [ip] })).toBe('listado'));

  it('un listado real prevalece aunque otra lista esté bloqueada', async () =>
    expect(await status({ [ZEN]: ['127.0.0.4'], [DBL]: ['127.255.255.254'] })).toBe('listado'));

  it.each([
    ['ZEN', '2.0.0.127.zen.spamhaus.org'],
    ['DBL', 'dbltest.com.dbl.spamhaus.org'],
    ['SURBL', 'test.surbl.org.multi.surbl.org'],
  ])('%s responde NXDOMAIN hasta en su punto de prueba (caso 8.8.8.8) → indeterminado, nunca limpio', async (_n, point) =>
    expect(await status({ [point]: dnsError('ENOTFOUND') })).toBe('indeterminado'));

  it('sin bloqueo ni listado → limpio', async () => expect(await status({})).toBe('limpio'));
});

describe('GitHub (Sensor D)', () => {
  const auth = async (token: string | undefined) => {
    let seen: string | undefined;
    const f: FetchLike = async (_u, init) => { seen = (init.headers as Record<string, string>).Authorization; return github()('', {}); };
    const r = await runSensors([createSensorD({ fetch: f, token }) as Sensor], D, 'public_passive');
    return { seen, data: r.results[0]!.data as SensorDData };
  };

  it('con token de entorno', async () => {
    vi.stubEnv('GITHUB_TOKEN', 'ghp_x');
    expect(await auth(undefined)).toMatchObject({ seen: 'Bearer ghp_x', data: { authenticated: true } });
  });
  it('sin token', async () => {
    vi.stubEnv('GITHUB_TOKEN', '');
    expect(await auth(undefined)).toMatchObject({ seen: undefined, data: { authenticated: false } });
  });

  it.each([
    [403, { 'x-ratelimit-remaining': '0' }, 'github_rate_limited'],
    [403, { 'retry-after': '60' }, 'github_rate_limited'],
    [403, {}, 'github_forbidden'],
    [429, {}, 'github_rate_limited'],
    [401, {}, 'github_bad_token'],
    [503, {}, 'github_unavailable'],
  ])('HTTP %i %j → %s, y A y B siguen en ok', async (status, headers, error) => {
    const r = await scan(healthy(), { fetch: github(status, { message: 'secreto' }, headers) });
    expect(get(r, 'D')).toMatchObject({ status: 'error', error, risk: null });
    expect([get(r, 'A').status, get(r, 'B').status]).toEqual(['ok', 'ok']);
    expect(JSON.stringify(r)).not.toContain('secreto');
  });

  it('403 que solo avisa del límite secundario en el cuerpo → github_rate_limited', async () => {
    const r = await scan(healthy(), { fetch: github(403, { message: 'You have exceeded a secondary rate limit. Please wait' }) });
    expect(get(r, 'D')).toMatchObject({ status: 'error', error: 'github_rate_limited' });
  });

  it.each([
    ['la conexión no responde', (_u: string, init: RequestInit) => new Promise<Response>((_, rej) =>
      init.signal!.addEventListener('abort', () => rej(new DOMException('x', 'AbortError'))))],
    ['el cuerpo no termina de llegar', async () => new Response(new ReadableStream({}))],
  ] as Array<[string, FetchLike]>)('timeout a los 8 s cuando %s', async (_n, fetch) => {
    vi.useFakeTimers();
    let done = false;
    const p = scan(healthy(), { fetch }).finally(() => { done = true; });
    await vi.advanceTimersByTimeAsync(7_999);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const r = await p;
    expect(get(r, 'D')).toMatchObject({ status: 'timeout', error: 'timeout' });
    expect(r).toMatchObject({ overallRisk: 'low', coverage: 'partial' });
  });
});

describe('fallos simultáneos', () => {
  const never = () => new Promise<never>(() => {});
  const failA = healthy({ txt: { [D]: dnsError('ESERVFAIL') } });

  it('caen A y D: B entrega su resultado limpio', async () => {
    const r = await scan(failA, { fetch: github(429) });
    expect(r.results.map((x) => [x.sensor, x.status, x.error])).toEqual([
      ['A', 'error', 'dns_lookup_failed'], ['B', 'ok', undefined], ['D', 'error', 'github_rate_limited'],
    ]);
    expect(b(r).generated).toBeGreaterThanOrEqual(15);
    expect(r).toMatchObject({ overallRisk: 'low', coverage: 'partial' });
  });

  it('DNS colgado: A se agota, B cierra antes sin concluir, D termina', async () => {
    vi.useFakeTimers();
    const p = scan({}, { dns: { resolveMx: never, resolveTxt: never, resolve4: never, resolve6: never } });
    await vi.advanceTimersByTimeAsync(8_000);
    expect((await p).results.map((x) => x.status)).toEqual(['timeout', 'error', 'ok']);
  });

  it('un hallazgo alto se conserva aunque otro sensor falle', async () => {
    const r = await scan(healthy({ mx: { 'prem0scorp.com': mx('mail.malo.net') } }), { fetch: github(403) });
    expect(r).toMatchObject({ overallRisk: 'high', coverage: 'partial' });
  });

  it('caen los tres: sin riesgo global, nunca "low"', async () => {
    const bad = () => Promise.reject(dnsError('ESERVFAIL'));
    const r = await scan({}, { dns: { resolveMx: bad, resolveTxt: bad, resolve4: bad, resolve6: bad }, fetch: github(500) });
    expect(r).toMatchObject({ overallRisk: null, coverage: 'none' });
  });

  it('un sensor que lanza de forma síncrona no tumba el escaneo ni filtra su mensaje', async () => {
    const boom: Sensor = { id: 'E', name: 'e', run: () => { throw new Error('clave=123'); } };
    const okD = createSensorD({ fetch: github(), token: '' }) as Sensor;
    const r = await runSensors([boom, okD], D, 'public_passive');
    expect(r.results.map((x) => x.error)).toEqual(['sensor_error', undefined]);
    expect(JSON.stringify(r)).not.toContain('clave');
  });

  it('los sensores omitidos no reducen la cobertura', async () => {
    const c: Sensor = { id: 'C', name: 'c', isApplicable: () => false, run: never };
    const r = await runSensors([c, createSensorD({ fetch: github(), token: '' }) as Sensor], D, 'public_passive');
    expect(r).toMatchObject({ overallRisk: 'low', coverage: 'full' });
  });
});
