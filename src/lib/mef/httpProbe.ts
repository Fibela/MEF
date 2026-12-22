/**
 * Petición HTTP mínima y acotada para el Sensor C.
 *
 * Se usa node:http(s) en lugar de fetch porque permite fijar la conexión a las IPs que ya validó
 * assertPublicHost: así un cambio de DNS entre la validación y la conexión (DNS rebinding) no
 * puede desviarla a una red interna. No sigue redirecciones ni lee más de 512 bytes.
 */
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIPv6 } from 'node:net';
import type { LookupFunction } from 'node:net';
import { MEF_USER_AGENT } from './sensors/sensorD';

export const MAX_BODY_BYTES = 512;

export interface ProbeOptions {
  method: 'HEAD' | 'GET';
  /** IPs ya validadas como públicas. Es responsabilidad de quien llama. */
  addresses: string[];
  timeoutMs: number;
  signal: AbortSignal;
}

export interface ProbeResponse {
  status: number;
  contentType: string | null;
  contentEncoding: string | null;
  location: string | null;
  /** Máximo 512 bytes, solo en memoria. Vacío en HEAD. */
  body: Buffer;
}

export type HttpProbe = (url: URL, opts: ProbeOptions) => Promise<ProbeResponse>;

function pinnedLookup(addresses: string[]): LookupFunction {
  const list = addresses.map((address) => ({ address, family: isIPv6(address) ? 6 : 4 }));
  return (_host, options, callback) => {
    if (options.all) callback(null, list);
    else callback(null, list[0]!.address, list[0]!.family);
  };
}

export const httpProbe: HttpProbe = (url, opts) =>
  new Promise((resolve, reject) => {
    const headers: Record<string, string> = { 'User-Agent': MEF_USER_AGENT, Accept: '*/*', 'Accept-Encoding': 'identity' };
    if (opts.method === 'GET') headers.Range = `bytes=0-${MAX_BODY_BYTES - 1}`;

    const send = url.protocol === 'https:' ? httpsRequest : httpRequest;
    const req = send(url, { method: opts.method, headers, agent: false, lookup: pinnedLookup(opts.addresses), signal: opts.signal });
    // Límite total (no de inactividad): también corta servidores que gotean datos.
    const timer = setTimeout(() => req.destroy(new Error('http_timeout')), opts.timeoutMs);
    const fail = (err: Error) => {
      clearTimeout(timer);
      reject(err);
    };
    req.on('error', fail);

    req.on('response', (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      const finish = () => {
        clearTimeout(timer);
        resolve({
          status: res.statusCode ?? 0,
          contentType: res.headers['content-type'] ?? null,
          contentEncoding: res.headers['content-encoding'] ?? null,
          location: res.headers.location ?? null,
          body: Buffer.concat(chunks).subarray(0, MAX_BODY_BYTES),
        });
        req.destroy();
      };
      res.on('error', fail);
      res.on('end', finish);
      res.on('data', (chunk: Buffer) => {
        if (size >= MAX_BODY_BYTES) return;
        chunks.push(chunk);
        size += chunk.length;
        if (size >= MAX_BODY_BYTES) finish();
      });
    });
    req.end();
  });
