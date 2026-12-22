import type { MxRecord } from 'node:dns';
import type { MefDns } from '../dns';

type Answer<T> = T | Error;
export interface FakeZone {
  mx?: Record<string, Answer<MxRecord[]>>;
  txt?: Record<string, Answer<string[][]>>;
  a?: Record<string, Answer<string[]>>;
  aaaa?: Record<string, Answer<string[]>>;
}

export function dnsError(code: string): Error {
  return Object.assign(new Error(code), { code });
}

/** Puntos de prueba de las listas negras: una DNSBL accesible siempre los responde como listados. */
export const HEALTHY_DNSBL: Record<string, string[]> = {
  '2.0.0.127.zen.spamhaus.org': ['127.0.0.10', '127.0.0.4', '127.0.0.2'],
  'dbltest.com.dbl.spamhaus.org': ['127.0.1.2'],
  'test.surbl.org.multi.surbl.org': ['127.0.0.254'],
};

/** DNS simulado con DNSBL accesibles (la zona puede sobrescribirlas): cualquier nombre no definido responde ENOTFOUND. */
export function fakeDns(zone: FakeZone): MefDns & { queries: string[] } {
  const queries: string[] = [];
  const lookup = <T>(table: Record<string, Answer<T>> | undefined, type: string, host: string): Promise<T> => {
    queries.push(`${type} ${host}`);
    const v = table?.[host];
    if (v === undefined) return Promise.reject(dnsError('ENOTFOUND'));
    return v instanceof Error ? Promise.reject(v) : Promise.resolve(v);
  };
  return {
    queries,
    resolveMx: (h) => lookup(zone.mx, 'MX', h),
    resolveTxt: (h) => lookup(zone.txt, 'TXT', h),
    resolve4: (h) => lookup({ ...HEALTHY_DNSBL, ...zone.a }, 'A', h),
    resolve6: (h) => lookup(zone.aaaa, 'AAAA', h),
  };
}
