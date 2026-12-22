import { createServer } from 'node:http';
import type { RequestListener, Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { httpProbe } from '../httpProbe';

let server: Server | undefined;
afterEach(() => { server?.closeAllConnections(); server?.close(); server = undefined; });

async function listen(handler: RequestListener): Promise<string> {
  server = createServer(handler);
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', r));
  return `http://sitio-inexistente.com:${(server!.address() as AddressInfo).port}`;
}
const opts = { addresses: ['127.0.0.1'], timeoutMs: 1000, signal: new AbortController().signal };

describe('httpProbe (servidor HTTP real)', () => {
  it('conecta a la IP fijada, conserva Host y se identifica con el User-Agent del MEF', async () => {
    let seen: Record<string, unknown> = {};
    const base = await listen((req, res) => { seen = { method: req.method, host: req.headers.host, ua: req.headers['user-agent'] }; res.end(); });
    const r = await httpProbe(new URL(`${base}/.env`), { ...opts, method: 'HEAD' });
    expect(r.status).toBe(200);
    expect(seen).toMatchObject({ method: 'HEAD', ua: 'PremosCorp-MEF-Scanner/1.0' });
    expect(seen.host).toMatch(/^sitio-inexistente\.com:/);
  });

  it('nunca entrega más de 512 bytes y corta una descarga infinita aunque el servidor ignore Range', async () => {
    let range: string | undefined;
    let closed = false;
    const base = await listen((req, res) => {
      range = req.headers.range;
      const t = setInterval(() => res.write('x'.repeat(4096)), 1);
      res.on('close', () => { closed = true; clearInterval(t); });
    });
    const r = await httpProbe(new URL(`${base}/backup.sql`), { ...opts, method: 'GET' });
    expect(range).toBe('bytes=0-511');
    expect(r.body.length).toBe(512);
    await expect.poll(() => closed).toBe(true);
  });

  it('no sigue redirecciones por su cuenta', async () => {
    const base = await listen((_q, res) => { res.writeHead(302, { location: 'http://169.254.169.254/' }); res.end(); });
    expect(await httpProbe(new URL(base), { ...opts, method: 'HEAD' })).toMatchObject({ status: 302, location: 'http://169.254.169.254/' });
  });

  it('corta servidores que gotean datos sin terminar', async () => {
    const base = await listen((_q, res) => { const t = setInterval(() => res.write('x'), 20); res.on('close', () => clearInterval(t)); });
    await expect(httpProbe(new URL(base), { ...opts, timeoutMs: 150, method: 'GET' })).rejects.toThrow('http_timeout');
  });

  it('respeta la señal de aborto del runner', async () => {
    const base = await listen(() => {});
    const c = new AbortController();
    const p = httpProbe(new URL(base), { ...opts, signal: c.signal, method: 'HEAD' });
    setTimeout(() => c.abort(), 20);
    await expect(p).rejects.toThrow();
  });
});
