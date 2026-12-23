import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import type { HttpProbe, ProbeResponse } from '../httpProbe';
import { runSensors } from '../runner';
import { SENSITIVE_FILES, createSensorC } from '../sensors/sensorC';
import type { SensorCData } from '../sensors/sensorC';
import { dnsError, fakeDns } from './fakeDns';
import type { FakeZone } from './fakeDns';

const D = 'empresa.com';
const PUBLIC: FakeZone = { a: { [D]: ['93.184.216.34'], [`www.${D}`]: ['93.184.216.35'] } };

type Reply = { status?: number; type?: string; body?: string | Buffer; location?: string; encoding?: string } | Error;
type Handler = (url: URL, method: string) => Reply;

function site(handler: Handler) {
  const calls: Array<{ method: string; url: string; addresses: string[]; at: number }> = [];
  const probe: HttpProbe = async (url, o): Promise<ProbeResponse> => {
    calls.push({ method: o.method, url: url.href, addresses: o.addresses, at: Date.now() });
    const r = handler(url, o.method);
    if (r instanceof Error) throw r;
    return {
      status: r.status ?? 200, contentType: r.type ?? 'application/octet-stream', contentEncoding: r.encoding ?? null,
      location: r.location ?? null, body: o.method === 'GET' ? Buffer.from(r.body ?? '').subarray(0, 512) : Buffer.alloc(0),
    };
  };
  return { probe, calls };
}

async function scan(handler: Handler, zone: FakeZone = PUBLIC, extra: { budgetMs?: number; minGapMs?: number } = {}) {
  const s = site(handler);
  const sensor = createSensorC({ dns: fakeDns(zone), probe: s.probe, minGapMs: 0, ...extra });
  const scanResult = await runSensors([sensor], D, 'verified_full');
  const result = scanResult.results[0]!;
  return { ...s, result, data: result.data as SensorCData };
}

const only = (path: string, reply: Reply): Handler => (u) => (u.pathname === path ? reply : { status: 404, type: 'text/html' });
const PHPINFO = '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "DTD/xhtml1-transitional.dtd">\n<html xmlns="http://www.w3.org/1999/xhtml"><head>\n<style type="text/css">\nbody {background-color: #fff; color: #222; font-family: sans-serif;}\npre {margin: 0; font-family: monospace;}\n';
const SPA = '<!doctype html><html><head><title>Mi app</title></head><body></body></html>';

describe('Sensor C: archivos expuestos', () => {
  it.each([
    ['/.env', '# config\nAPP_NAME=x\nDB_PASSWORD=S3creto!', 'application/octet-stream', 'credentials', 'critical'],
    ['/.git/HEAD', 'ref: refs/heads/main\n', 'text/plain', 'source_code', 'high'],
    ['/.git/HEAD', 'a'.repeat(40) + '\n', 'text/plain', 'source_code', 'high'],
    ['/backup.sql', '-- MySQL dump 10.13  Distrib 8.0\n', 'application/sql', 'database', 'critical'],
    ['/db.sql', '\nCREATE TABLE users (id int);', 'text/plain', 'database', 'critical'],
    ['/backup.zip', Buffer.from([0x50, 0x4b, 3, 4, 20, 0]), 'application/zip', 'backup', 'critical'],
    ['/wp-config.php.bak', '<?php\n/**\n * The base configuration for WordPress\n', 'application/octet-stream', 'credentials', 'critical'],
    ['/phpinfo.php', PHPINFO, 'text/html; charset=UTF-8', 'diagnostics', 'medium'],
  ])('detecta %s (%#)', async (path, body, type, category, risk) => {
    const { result, data } = await scan(only(path, { type, body }));
    expect(result).toMatchObject({ status: 'ok', risk });
    expect(data).toMatchObject({ exposedCount: 1, exposedByCategory: { [category]: 1 }, checked: 7, inconclusive: 0 });
    expect(result.findings).toMatchObject([{ code: `c.exposed.${category}`, risk, whyItMattersKey: `mef.why.c.exposed.${category}` }]);
  });

  it('nunca expone contenido, rutas ni URL en el resultado', async () => {
    const { result } = await scan(only('/.env', { body: 'DB_PASSWORD=S3creto!' }));
    const json = JSON.stringify(result);
    for (const s of ['S3creto', 'DB_PASSWORD', '.env', 'http']) expect(json).not.toContain(s);
  });

  it('agrupa por categoría', async () => {
    const { result, data } = await scan((u) => (u.pathname.endsWith('.sql') ? { body: '-- PostgreSQL database dump' } : { status: 404 }));
    expect(data.exposedByCategory).toEqual({ database: 2 });
    expect(result.findings).toHaveLength(1);
  });
});

describe('Sensor C: soft-404', () => {
  it('una SPA que responde 200 a todo no genera hallazgos', async () => {
    const { result, data } = await scan(() => ({ type: 'text/html', body: SPA }));
    expect(result).toMatchObject({ risk: 'low', findings: [] });
    expect(data).toMatchObject({ exposedCount: 0, soft404: 7 });
  });

  it.each([
    ['HTML servido como octet-stream', { body: SPA }],
    ['JSON de error con 200', { type: 'application/json', body: '{"error":"not found"}' }],
    ['texto plano', { type: 'text/plain', body: 'Not found' }],
    ['cuerpo vacío', { type: 'text/plain', body: '' }],
    ['página que menciona las firmas', { type: 'text/html', body: '<p>ref: refs/heads/main DB_NAME=x phpinfo() CREATE TABLE</p>' }],
    ['tipo incompatible', { type: 'image/png', body: 'APP_KEY=x' }],
  ])('descarta %s', async (_n, reply) => {
    expect((await scan(() => reply)).data).toMatchObject({ exposedCount: 0, soft404: 7 });
  });
});

describe('Sensor C: portal que responde 200 a todo', () => {
  // Primeros 512 bytes de la portada del portal, tomados el 22-12-2026.
  const PORTAL = readFileSync(new URL('./fixtures/portal-shell.html', import.meta.url));
  const HTML = 'text/html; charset=utf-8';

  it('la portada real en las 7 rutas da exposedCount 0 y soft404 7', async () => {
    const { data } = await scan(() => ({ type: HTML, body: PORTAL }));
    expect(data).toMatchObject({ exposedCount: 0, soft404: 7, inconclusive: 0 });
  });

  it('un /.env verdadero dentro de la SPA da exposedCount 1 y soft404 6', async () => {
    const { result, data } = await scan((u) => (u.pathname === '/.env' ? { body: 'DB_PASSWORD=x\n' } : { type: HTML, body: PORTAL }));
    expect(data).toMatchObject({ exposedCount: 1, exposedByCategory: { credentials: 1 }, soft404: 6 });
    expect(result.risk).toBe('critical');
  });
});

describe('Sensor C: .env con claves en minúscula', () => {
  it.each([
    ['simple', 'db_password=S3creto\n'],
    ['con comentario, comillas y export', '# local\nexport api_key="a b;c"\nmailFrom=\'x\'\n'],
    ['mezcla de mayúsculas', 'app_name=x\nAPP_KEY=base64:abc=\n'],
    ['cortado en el byte 512', `db_host=localhost\n${'a_b=1\n'.repeat(82)}token=(sin terminar`],
  ])('detecta un archivo %s', async (_n, body) => {
    expect((await scan(only('/.env', { body }))).data.exposedCount).toBe(1);
  });

  it.each([
    ['JavaScript minificado', 'a=function(){return 1};b=2'],
    ['texto con un signo igual', 'total = 5 unidades\nGracias por su visita'],
    ['una sola clave seguida de prosa', 'pagina=1\nEsta página no existe'],
    ['una consulta', 'q=1&r=2'],
  ])('descarta %s', async (_n, body) => {
    expect((await scan(only('/.env', { type: 'text/plain', body }))).data).toMatchObject({ exposedCount: 0, soft404: 1 });
  });
});

describe('Sensor C: servidores que no atienden HEAD', () => {
  const noHead = (status: number, get: Handler): Handler => (u, m) => (m === 'HEAD' ? { status } : get(u, m));

  it.each([400, 403, 404, 405, 410, 501])('detecta el archivo si HEAD da %i y GET da 200', async (status) => {
    const { data } = await scan(noHead(status, only('/.env', { body: 'db_password=S3creto' })));
    expect(data).toMatchObject({ exposedCount: 1, exposedByCategory: { credentials: 1 }, checked: 7, inconclusive: 0 });
  });

  it('un soft-404 que solo aparece en GET no genera hallazgos', async () => {
    const { result, data } = await scan(noHead(404, () => ({ type: 'text/html', body: SPA })));
    expect(result).toMatchObject({ risk: 'low', findings: [] });
    expect(data).toMatchObject({ exposedCount: 0, soft404: 7 });
  });

  it('sigue la redirección a www aunque solo la dé GET, y no sale del dominio', async () => {
    const to = (host: string): Handler => noHead(405, (u) =>
      u.hostname === D ? { status: 301, location: `https://${host}${u.pathname}` } : only('/.env', { body: 'A_B=1' })(u, 'GET'));
    expect((await scan(to(`www.${D}`))).data.exposedCount).toBe(1);
    const out = await scan(to('tercero.com'));
    expect(out.data).toMatchObject({ exposedCount: 0, checked: 7 });
    expect(out.calls.some((c) => c.url.includes('tercero'))).toBe(false);
  });

  it('si GET falla en el servidor, no es concluyente', async () => {
    const r = await scan((u, m) => ({ status: u.pathname === '/.env' && m === 'GET' ? 503 : 404 }));
    expect(r.data).toMatchObject({ checked: 6, inconclusive: 1 });
  });
});

describe('Sensor C: peticiones acotadas', () => {
  it('si HEAD da 404, confirma con un solo GET por ruta', async () => {
    const { calls } = await scan(() => ({ status: 404 }));
    expect(calls.map((c) => c.method)).toEqual(Array(7).fill(['HEAD', 'GET']).flat());
    expect([...new Set(calls.map((c) => new URL(c.url).pathname))].sort()).toEqual(
      ['/.env', '/.git/HEAD', '/backup.sql', '/backup.zip', '/db.sql', '/phpinfo.php', '/wp-config.php.bak'],
    );
    expect(SENSITIVE_FILES).toHaveLength(7);
  });

  it('no hace GET si HEAD redirige fuera, falla en el servidor o pide esperar', async () => {
    for (const reply of [{ status: 302, location: '/' }, { status: 503 }, { status: 408 }, { status: 429 }]) {
      const { calls } = await scan(() => reply);
      expect(calls.every((c) => c.method === 'HEAD')).toBe(true);
    }
  });

  it('espacia las peticiones', async () => {
    const { calls } = await scan(() => ({ status: 404 }), PUBLIC, { minGapMs: 20 });
    for (let i = 1; i < calls.length; i++) expect(calls[i]!.at - calls[i - 1]!.at).toBeGreaterThanOrEqual(18);
  });

  it('se detiene ante un 429 y lo declara no concluyente', async () => {
    const { calls, result, data } = await scan((u) => (u.pathname === SENSITIVE_FILES[0]!.path ? { status: 404 } : { status: 429 }));
    expect(calls.map((c) => c.method)).toEqual(['HEAD', 'GET', 'HEAD']);
    expect(data).toMatchObject({ checked: 1, inconclusive: 6 });
    expect(result.findings).toMatchObject([{ code: 'c.inconclusive', risk: 'low' }]);
  });

  it('conserva lo ya encontrado si se agota el presupuesto de tiempo', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const { result, data } = await scan((_u, m) => { if (m === 'GET') vi.setSystemTime(Date.now() + 5000); return { body: 'APP_KEY=x' }; }, PUBLIC, { budgetMs: 4000 });
      expect(result.status).toBe('ok');
      expect(data).toMatchObject({ exposedCount: 1, inconclusive: 6 });
    } finally { vi.useRealTimers(); }
  });
});

describe('Sensor C: red y anti-SSRF', () => {
  it.each([
    ['privada', { a: { [D]: ['10.0.0.5'] } }],
    ['metadata cloud', { a: { [D]: ['169.254.169.254'] } }],
    ['mezcla pública y privada', { a: { [D]: ['93.184.216.34', '127.0.0.1'] } }],
    ['IPv4 mapeada', { aaaa: { [D]: ['::ffff:10.0.0.1'] } }],
    ['NAT64', { aaaa: { [D]: ['64:ff9b::7f00:1'] } }],
  ])('no hace ninguna petición si la IP es %s', async (_n, zone) => {
    const { calls, result } = await scan(() => ({ status: 404 }), zone);
    expect(calls).toEqual([]);
    expect(result).toMatchObject({ status: 'error', risk: null });
  });

  it('funciona en un dominio con solo IPv6 y fija la IP validada', async () => {
    const { calls, result } = await scan(() => ({ status: 404 }), { aaaa: { [D]: ['2606:4700::1111'] } });
    expect(result.status).toBe('ok');
    expect(calls.every((c) => c.addresses[0] === '2606:4700::1111')).toBe(true);
  });

  it('un dominio sin sitio web termina limpio y sin peticiones; un fallo de DNS no', async () => {
    const none = await scan(() => ({ status: 404 }), { a: { [D]: dnsError('ENODATA') } });
    expect(none.calls).toEqual([]);
    expect(none.result).toMatchObject({ status: 'ok', risk: 'low', data: { web: 'none', checked: 0 } });
    const fail = await scan(() => ({ status: 404 }), { a: { [D]: dnsError('ESERVFAIL') } });
    expect(fail.result.status).toBe('error');
  });

  it('usa HTTP si HTTPS no conecta, y falla si ninguno responde', async () => {
    const http = await scan((u) => (u.protocol === 'https:' ? new Error('x') : only('/.env', { body: 'A_B=1' })(u, '')));
    expect(http.data.exposedCount).toBe(1);
    const down = await scan(() => new Error('ECONNREFUSED 93.184.216.34'));
    expect(down.result).toMatchObject({ status: 'error', risk: null });
    expect(down.result.error).not.toContain('93.184.216.34');
  });

  it('sigue la redirección canónica a www revalidando su IP', async () => {
    const h: Handler = (u) => (u.hostname === D ? { status: 301, location: `https://www.${D}${u.pathname}` } : only('/.git/HEAD', { body: 'ref: refs/heads/main' })(u, ''));
    const ok = await scan(h);
    expect(ok.data.exposedByCategory).toEqual({ source_code: 1 });
    expect(ok.calls.find((c) => c.url.includes('www.'))!.addresses).toEqual(['93.184.216.35']);
    const evil = await scan(h, { a: { [D]: ['93.184.216.34'], [`www.${D}`]: ['127.0.0.1'] } });
    expect(evil.calls.some((c) => c.url.includes('www.'))).toBe(false);
    expect(evil.result.status).toBe('error');
  });

  it.each([
    ['otro dominio', 'https://tercero.com/.env'],
    ['un subdominio no verificado', `https://admin.${D}/.env`],
    ['otro puerto', `https://${D}:8443/.env`],
    ['la portada', '/'],
    ['otro esquema', 'file:///etc/passwd'],
    ['una URL inválida', 'http://['],
  ])('no sigue redirecciones a %s', async (_n, location) => {
    const { calls, data } = await scan(() => ({ status: 302, location }));
    expect(calls).toHaveLength(7);
    expect(data).toMatchObject({ exposedCount: 0, checked: 7 });
  });

  it('corta los bucles de redirección', async () => {
    const { calls, result } = await scan((u) => ({ status: 301, location: u.pathname }));
    expect(calls.length).toBeLessThanOrEqual(21);
    expect(result.status).toBe('error');
  });

  it('errores 5xx y respuestas comprimidas cuentan como no concluyentes, no como limpias', async () => {
    const r = await scan((u) => (u.pathname === '/.env' ? { status: 503 } : u.pathname === '/db.sql' ? { encoding: 'gzip', body: 'zz' } : { status: 404 }));
    expect(r.data).toMatchObject({ checked: 5, inconclusive: 2 });
    expect((await scan(() => ({ status: 503 }))).result.status).toBe('error');
  });
});
