import { afterEach, describe, expect, it, vi } from 'vitest';
import { runSensors } from '../runner';
import { runMefScan } from '../scan';
import type { FetchLike } from '../sensors/sensorD';
import { createSensorE, queryBreachSources, type BreachSource } from '../sensors/sensorE';
import type { Sensor } from '../types';
import { confirmDomainVerification, createChallenge } from '../verification';
import { fakeDns } from './fakeDns';
import { memoryStore } from './memoryStore';

const D = 'empresa.com';

/** Formas contrastadas con las API reales el 22 dic 2026, con PII añadida a propósito. */
const breach = (o: Record<string, unknown> = {}) => ({
  breachID: 'Empresa', breachedDate: '2021-10-04T00:00:00+00:00', addedDate: '2022-01-01T00:00:00+00:00', domain: D,
  exposedData: ['Email addresses', 'Names'], exposedRecords: 153_000_000, exposureDescription: 'Lista de ana@empresa.com con clave Secreta123',
  industry: 'IT', logo: 'https://x.test/logo.png', passwordRisk: 'plaintext', referenceURL: 'https://x.test/dump', searchable: true, sensitive: false, verified: true, ...o,
});
const xon = (...items: unknown[]) => ({ status: 'success', exposedBreaches: items });
const hudson = (o: Record<string, unknown> = {}) => ({
  total: 0, totalStealers: 30_000_000, employees: 0, users: 0, third_parties: 0, logo: '', totalUrls: 0,
  last_employee_compromised: null, last_user_compromised: null, stealerFamilies: {}, data: { employees_urls: [], clients_urls: [], all_urls: [] }, ...o,
});

type Reply = { status?: number; body?: unknown; raw?: string } | Error;
function api(replies: { x?: Reply; h?: Reply } = {}) {
  return vi.fn<FetchLike>(async (url) => {
    const isX = new URL(url).hostname === 'api.xposedornot.com';
    const r = isX ? (replies.x ?? { body: xon() }) : (replies.h ?? { body: hudson() });
    if (r instanceof Error) throw r;
    return new Response(r.raw ?? JSON.stringify(r.body ?? {}), { status: r.status ?? 200 });
  });
}
const BOTH: BreachSource[] = ['xposedornot', 'hudsonrock'];
const query = (f: FetchLike, domain = D, sources = BOTH) => queryBreachSources(domain, new AbortController().signal, sources, { fetch: f });
const hosts = (f: ReturnType<typeof api>) => f.mock.calls.map(([u]) => new URL(u).hostname).sort();
const enable = (xposedornot?: string, hudsonrock?: string) => {
  vi.stubEnv('MEF_ENABLE_EXTERNAL_BREACHES', xposedornot);
  vi.stubEnv('MEF_ENABLE_HUDSON_ROCK', hudsonrock);
};
const codes = (o: { findings: Array<{ code: string }> }) => o.findings.map((f) => f.code);

afterEach(() => vi.unstubAllEnvs());

describe('interruptor y verificación §5', () => {
  const run = (f: FetchLike, mode: 'public_passive' | 'verified_full') => runSensors([createSensorE({ fetch: f }) as Sensor], D, mode);

  it.each([undefined, '', 'false', '1', 'yes', 'TRUE '])('los dos interruptores en %j → apagado y sin peticiones', async (v) => {
    enable(v, v);
    const f = api();
    expect((await run(f, 'verified_full')).results[0]).toMatchObject({ sensor: 'E', status: 'skipped' });
    expect(f).not.toHaveBeenCalled();
  });

  it.each([
    ['true', undefined, ['api.xposedornot.com']],
    ['true', 'false', ['api.xposedornot.com']],
    [undefined, 'true', ['cavalier.hudsonrock.com']],
    ['true', 'true', ['api.xposedornot.com', 'cavalier.hudsonrock.com']],
  ])('XposedOrNot=%j y Hudson Rock=%j → solo consulta %j', async (x, h, expected) => {
    enable(x, h);
    const f = api();
    expect((await run(f, 'verified_full')).results[0]!.status).toBe('ok');
    expect(hosts(f)).toEqual(expected);
  });

  it('una fuente apagada no se presenta como fallo ni como cero', async () => {
    const x = await query(api(), D, ['xposedornot']);
    expect(x).toMatchObject({ findings: [], data: { sources: { xposedornot: 'ok', hudsonrock: 'not_queried' }, infostealers: null } });
    const h = await query(api(), D, ['hudsonrock']);
    expect(h).toMatchObject({ findings: [], data: { sources: { xposedornot: 'not_queried', hudsonrock: 'ok' }, breaches: null } });
  });

  it('con Hudson Rock apagado, un fallo de XposedOrNot es un error y no recurre a Hudson Rock', async () => {
    enable('true', 'false');
    const f = api({ x: { status: 503 } });
    expect((await run(f, 'verified_full')).results[0]).toMatchObject({ status: 'error', error: 'breach_sources_unavailable' });
    expect(hosts(f)).toEqual(['api.xposedornot.com']);
  });

  it('encendido pero sin verificar → omitido y sin peticiones', async () => {
    enable('true', 'true');
    const f = api();
    expect((await run(f, 'public_passive')).results[0]!.status).toBe('skipped');
    expect(f).not.toHaveBeenCalled();
  });

  it('runMefScan: solo consulta con la llave de un dominio verificado', async () => {
    enable('true', 'true');
    const c = createChallenge(D)!;
    const dns = fakeDns({ txt: { [D]: [[c.txtValue]] } });
    const store = memoryStore();
    await confirmDomainVerification({ domain: D, accessKey: c.accessKey, dns, store });
    const f = api();
    const sensors = [createSensorE({ fetch: f }) as Sensor];
    expect((await runMefScan({ domain: D, accessKey: createChallenge(D)!.accessKey, dns, store, sensors }))!.results[0]!.status).toBe('skipped');
    expect(f).not.toHaveBeenCalled();
    expect((await runMefScan({ domain: D, accessKey: c.accessKey, dns, store, sensors }))!.results[0]!.status).toBe('ok');
    expect(f).toHaveBeenCalledTimes(2);
  });
});

describe('peticiones', () => {
  it('solo envía el dominio a los dos hosts fijos, sin llaves ni redirecciones', async () => {
    const f = api();
    await query(f);
    expect(f.mock.calls.map(([u]) => u).sort()).toEqual([
      'https://api.xposedornot.com/v1/breaches?domain=empresa.com',
      'https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=empresa.com',
    ]);
    for (const [, init] of f.mock.calls) {
      expect(init).toMatchObject({ method: 'GET', redirect: 'error' });
      expect(Object.keys(init.headers as object).sort()).toEqual(['Accept', 'User-Agent']);
    }
  });

  it('no consulta Hudson Rock para un subdominio: su respuesta no dice a qué dominio corresponde', async () => {
    const f = api();
    const out = await query(f, `app.${D}`);
    expect(f.mock.calls.map(([u]) => new URL(u).hostname)).toEqual(['api.xposedornot.com']);
    expect(out.data).toMatchObject({ sources: { hudsonrock: 'not_queried' }, infostealers: null });
    expect(codes(out)).toEqual(['e.source.incomplete']);
  });
});

describe('resultados', () => {
  it('sin registros en ninguna fuente → low, sin hallazgos', async () => {
    expect(await query(api())).toEqual({
      risk: 'low', findings: [],
      data: {
        sources: { xposedornot: 'ok', hudsonrock: 'ok' },
        breaches: { count: 0, items: [], unnamed: 0 },
        infostealers: { employees: 0, users: 0, lastEmployeeMonth: null, lastUserMonth: null },
      },
    });
  });

  it('brechas: nombre, año y tipos de datos, de la más reciente a la más antigua', async () => {
    const out = await query(api({ x: { body: xon(breach({ breachID: 'Vieja', breachedDate: '2012-01-01' }), breach({ exposedData: ['Passwords', 'Email addresses', 'Shoe size'] })) } }));
    expect(out.data.breaches).toEqual({
      count: 2, unnamed: 0,
      items: [
        { name: 'Empresa', year: 2021, dataTypes: ['email', 'password', 'other'] },
        { name: 'Vieja', year: 2012, dataTypes: ['email', 'name'] },
      ],
    });
  });

  it.each([
    [['Email addresses', 'Names'], 'medium', 'e.breaches.known'],
    [['Passwords'], 'high', 'e.breaches.passwords'],
  ])('brecha con %j → %s', async (exposedData, risk, code) => {
    const out = await query(api({ x: { body: xon(breach({ exposedData })) } }));
    expect(out.risk).toBe(risk);
    expect(out.findings[0]).toMatchObject({ code, risk, whyItMattersKey: `mef.why.${code}` });
  });

  it('descarta brechas de otros dominios', async () => {
    const out = await query(api({ x: { body: xon(breach({ domain: 'otra.com' }), breach({ domain: 'EMPRESA.com' })) } }));
    expect(out.data.breaches!.count).toBe(1);
  });

  it('infostealers: empleados → high, usuarios → medium, con fecha solo por mes', async () => {
    const body = hudson({ employees: 3, users: 40, last_employee_compromised: '2026-11-07T20:37:15.000Z', last_user_compromised: '2025-02-01T00:00:00.000Z' });
    const out = await query(api({ h: { body } }));
    expect(out.data.infostealers).toEqual({ employees: 3, users: 40, lastEmployeeMonth: '2026-11', lastUserMonth: '2025-02' });
    expect(out.findings.map((f) => [f.code, f.risk])).toEqual([['e.infostealers.employees', 'high'], ['e.infostealers.users', 'medium']]);
    expect(out.risk).toBe('high');
  });
});

describe('sanitización de PII', () => {
  const LEAKS = ['ana@', '@', 'Secreta123', 'jperez', '10.1.2.3', 'PC-ANA', 'intranet', 'x.test', '5512345678', '153000000', 'd41d8cd98f00b204e9800998ecf8427e'];

  it('ningún campo con correos, usuarios, contraseñas, IP o URL llega al resultado', async () => {
    const f = api({
      x: { body: { ...xon(breach({ exposedData: ['Passwords', 'ana@empresa.com:Secreta123', { user: 'jperez' }] })), emails: ['ana@empresa.com'] } },
      h: {
        body: hudson({
          employees: 2, users: 1, last_employee_compromised: '2026-11-07T20:37:15.000Z', last_user_compromised: 'jperez',
          stealers: [{ computer_name: 'PC-ANA', ip: '10.1.2.3', top_logins: ['jperez'], top_passwords: ['Secreta123'] }],
          data: { employees_urls: [{ occurrence: 1, type: 'x', url: 'https://intranet.empresa.com/?u=jperez' }] },
        }),
      },
    });
    enable('true', 'true');
    const scan = await runSensors([createSensorE({ fetch: f }) as Sensor], D, 'verified_full');
    expect(scan.results[0]!.status).toBe('ok');
    const s = JSON.stringify(scan);
    for (const leak of LEAKS) expect(s).not.toContain(leak);
  });

  it.each([
    'ana@empresa.com', 'ana＠empresa.com', 'ana%40empresa.com', 'ana:Secreta123', 'https://x.test/dump', '5512345678', '55 1234 5678', '10.1.2.3',
    'd41d8cd98f00b204e9800998ecf8427e', 'a\nb', '<b>x</b>', 'x'.repeat(61), '', 42, null, { user: 'jperez' },
  ])('nombre de brecha sospechoso %j → se cuenta, pero no se muestra', async (breachID) => {
    const out = await query(api({ x: { body: xon(breach({ breachID })) } }));
    expect(out.data.breaches).toEqual({ count: 1, items: [], unnamed: 1 });
    expect(out.risk).toBe('medium');
    if (typeof breachID === 'string' && breachID) expect(JSON.stringify(out)).not.toContain(JSON.stringify(breachID).slice(1, -1));
  });

  it.each(['Adobe', 'Bolt.new', 'Dropbox-2012', "Domino's India", 'Compilación 2019', 'AT&T', '000webhost'])('conserva el nombre público %s', async (breachID) => {
    const out = await query(api({ x: { body: xon(breach({ breachID })) } }));
    expect(out.data.breaches!.items[0]!.name).toBe(breachID);
  });

  it('una fecha imposible queda sin año ni mes', async () => {
    const out = await query(api({ x: { body: xon(breach({ breachedDate: '9999-ana' })) }, h: { body: hudson({ users: 1, last_user_compromised: '2026-13-40' }) } }));
    expect(out.data.breaches!.items[0]!.year).toBeNull();
    expect(out.data.infostealers!.lastUserMonth).toBeNull();
  });
});

describe('fallos de las fuentes', () => {
  it.each<[string, Reply, string]>([
    ['429', { status: 429 }, 'rate_limited'],
    ['404', { status: 404, body: { detail: 'Not Found' } }, 'unavailable'],
    ['503', { status: 503, body: { detail: 'interno' } }, 'unavailable'],
    ['red caída', new TypeError('fetch failed secreto'), 'unavailable'],
    ['HTML', { raw: '<html>' }, 'bad_response'],
    ['forma inesperada', { body: { foo: 1 } }, 'bad_response'],
    ['null', { raw: 'null' }, 'bad_response'],
    ['respuesta enorme', { raw: JSON.stringify({ x: 'a'.repeat(5_000_001) }) }, 'bad_response'],
  ])('%s: la otra fuente sigue contando y el resultado se marca incompleto', async (_n, reply, state) => {
    const x = await query(api({ x: reply, h: { body: hudson({ employees: 1 }) } }));
    expect(x.data).toMatchObject({ sources: { xposedornot: state, hudsonrock: 'ok' }, breaches: null });
    expect(codes(x)).toEqual(['e.infostealers.employees', 'e.source.incomplete']);
    const h = await query(api({ h: reply, x: { body: xon(breach()) } }));
    expect(h.data).toMatchObject({ sources: { xposedornot: 'ok', hudsonrock: state }, infostealers: null });
    expect(codes(h)).toEqual(['e.breaches.known', 'e.source.incomplete']);
  });

  it.each([-1, 1.5, '3', null])('conteo de Hudson Rock no válido (%j) → bad_response, nunca un cero falso', async (employees) =>
    expect((await query(api({ h: { body: hudson({ employees }) } }))).data.sources.hudsonrock).toBe('bad_response'));

  it('XposedOrNot sin brechas (respuesta real) → cero', async () => {
    const body = { status: 'Not Found', message: 'No breaches found for the provided criteria', exposedBreaches: null };
    expect((await query(api({ x: { body } }))).data.breaches).toEqual({ count: 0, items: [], unnamed: 0 });
  });

  it('si fallan las dos → error público, sin verde falso', async () => {
    enable('true', 'true');
    const f = api({ x: { status: 500 }, h: new Error('secreto') });
    const r = await runSensors([createSensorE({ fetch: f }) as Sensor], D, 'verified_full');
    expect(r).toMatchObject({ overallRisk: null, results: [{ status: 'error', error: 'breach_sources_unavailable' }] });
  });

  it('una fuente colgada no hace perder la respuesta de la otra', async () => {
    const quick = api();
    const f: FetchLike = (url, init) =>
      url.includes('hudsonrock')
        ? new Promise((_, reject) => init.signal!.addEventListener('abort', () => reject(init.signal!.reason)))
        : quick(url, init);
    const out = await queryBreachSources(D, new AbortController().signal, BOTH, { fetch: f, sourceTimeoutMs: 20 });
    expect(out.data.sources).toEqual({ xposedornot: 'ok', hudsonrock: 'unavailable' });
  });

  it('el timeout del runner cancela las dos peticiones', async () => {
    enable('true', 'true');
    const signals: AbortSignal[] = [];
    const f: FetchLike = (_u, init) => new Promise((_, reject) => {
      signals.push(init.signal!);
      init.signal!.addEventListener('abort', () => reject(init.signal!.reason));
    });
    const r = await runSensors([createSensorE({ fetch: f }) as Sensor], D, 'verified_full', { timeoutMs: 20 });
    expect(r.results[0]!.status).toBe('timeout');
    expect(signals.map((s) => s.aborted)).toEqual([true, true]);
  });
});
