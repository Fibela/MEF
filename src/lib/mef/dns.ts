import { Resolver } from 'node:dns/promises';
import type { MxRecord } from 'node:dns';

/** Subconjunto de dns.promises que usan los sensores. Permite inyectar un DNS simulado en tests. */
export interface MefDns {
  resolveMx(host: string): Promise<MxRecord[]>;
  resolveTxt(host: string): Promise<string[][]>;
  resolve4(host: string): Promise<string[]>;
  resolve6(host: string): Promise<string[]>;
}

export interface SystemDnsOptions {
  /** Timeout por consulta en ms (el runner aplica además 8 s por sensor). */
  queryTimeoutMs?: number;
  tries?: number;
  /** Servidores DNS opcionales (p. ej. un resolvedor propio para consultas DNSBL). */
  servers?: string[];
  /** Al abortar se cancelan las consultas pendientes. */
  signal?: AbortSignal;
}

/** DNS real basado en el módulo nativo dns.promises, sin dependencias ni API keys. */
export function createSystemDns(opts: SystemDnsOptions = {}): MefDns {
  const resolver = new Resolver({ timeout: opts.queryTimeoutMs ?? 2_500, tries: opts.tries ?? 2 });
  if (opts.servers?.length) resolver.setServers(opts.servers);
  opts.signal?.addEventListener('abort', () => resolver.cancel(), { once: true });
  return {
    resolveMx: (h) => resolver.resolveMx(h),
    resolveTxt: (h) => resolver.resolveTxt(h),
    resolve4: (h) => resolver.resolve4(h),
    resolve6: (h) => resolver.resolve6(h),
  };
}

/** Códigos de dns que significan "el nombre/registro no existe" (no es un fallo). */
export function isNoData(err: unknown): boolean {
  const code = (err as { code?: string } | null)?.code;
  return code === 'ENOTFOUND' || code === 'ENODATA';
}
