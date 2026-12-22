import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';

/**
 * Normaliza y valida un FQDN. Devuelve null si no es válido.
 * Rechaza IPs, correos, URLs con ruta/puerto y etiquetas mal formadas:
 * el MEF opera exclusivamente a nivel de dominio.
 */
export function normalizeDomain(input: unknown): string | null {
  if (typeof input !== 'string') return null;
  let s = input.trim().toLowerCase();
  if (!s || s.length > 300 || s.includes('@')) return null;
  s = s.replace(/^https?:\/\//, '');
  if (/[/?#:\\\s]/.test(s)) return null;
  s = s.replace(/\.$/, '');
  if (isIP(s)) return null;
  const ascii = domainToASCII(s);
  if (!ascii || ascii.length > 253) return null;
  const labels = ascii.split('.');
  if (labels.length < 2) return null;
  const tld = labels[labels.length - 1]!;
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) return null;
  const label = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
  if (!labels.every((l) => label.test(l))) return null;
  // Nombres reservados que nunca deben escanearse.
  if (/(^|\.)(localhost|local|internal|intranet|home\.arpa|arpa|test|invalid|example)$/.test(ascii)) return null;
  return ascii;
}

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
}

const V4_BLOCKED: Array<[string, number]> = [
  ['0.0.0.0', 8], // "esta red"
  ['10.0.0.0', 8], // privada
  ['100.64.0.0', 10], // CGNAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local / metadata cloud
  ['172.16.0.0', 12], // privada
  ['192.0.0.0', 24], // asignaciones IETF
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.168.0.0', 16], // privada
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reservada + broadcast
];

function isBlockedV4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  return V4_BLOCKED.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (n & mask) === (ipv4ToInt(base) & mask);
  });
}

function expandV6(ip: string): number[] | null {
  let s = ip.toLowerCase().split('%')[0]!;
  // IPv4 embebida al final (::ffff:1.2.3.4)
  const v4 = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const n = ipv4ToInt(v4[1]!);
    s = s.slice(0, -v4[1]!.length) + ((n >>> 16).toString(16) + ':' + (n & 0xffff).toString(16));
  }
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const fill = s.includes('::') ? 8 - h.length - t.length : 0;
  const parts = [...h, ...Array(fill).fill('0'), ...t].map((p) => parseInt(p, 16));
  return parts.length === 8 && parts.every((p) => p >= 0 && p <= 0xffff) ? parts : null;
}

function isBlockedV6(ip: string): boolean {
  const p = expandV6(ip);
  if (!p) return true;
  const [a, b, c, d, e, f, g, h] = p as [number, number, number, number, number, number, number, number];
  if (a === 0 && b === 0 && c === 0 && d === 0 && e === 0) {
    // ::, ::1, ::ffff:x.x.x.x (IPv4 mapeada) y ::x.x.x.x (compatible)
    if (f === 0xffff || f === 0) {
      if (f === 0 && g === 0 && (h === 0 || h === 1)) return true;
      return isBlockedV4(`${g >> 8}.${g & 0xff}.${h >> 8}.${h & 0xff}`);
    }
  }
  if (a === 0x64 && b === 0xff9b && c === 1) return true; // NAT64 de uso local 64:ff9b:1::/48
  if (a === 0x2002) return true; // 6to4: encapsula una IPv4 arbitraria, incluso privada
  if (a === 0x2001 && b === 0) return true; // Teredo: ídem
  if (a === 0x64 && b === 0xff9b) return isBlockedV4(`${g >> 8}.${g & 0xff}.${h >> 8}.${h & 0xff}`); // NAT64
  if ((a & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
  if ((a & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((a & 0xff00) === 0xff00) return true; // multicast
  if (a === 0x2001 && b === 0x0db8) return true; // documentación
  return false;
}

/** true si la IP es privada, reservada, loopback, link-local o no parseable. */
export function isBlockedIp(ip: string): boolean {
  const v = isIP(ip);
  if (v === 4) return isBlockedV4(ip);
  if (v === 6) return isBlockedV6(ip);
  return true;
}

export interface HostResolver {
  resolve4(host: string): Promise<string[]>;
  resolve6(host: string): Promise<string[]>;
}

export type PublicHostCheck =
  | { ok: true; addresses: string[] }
  | { ok: false; reason: 'no_address' | 'private_address' };

/**
 * Guardarraíl anti-SSRF: resuelve A/AAAA y exige que TODAS las IPs sean públicas
 * antes de cualquier petición HTTP. Sin direcciones → no se permite la petición.
 * Nota: quien haga HTTP debe conectar a una de estas IPs ya validadas (o volver a validar),
 * para evitar DNS rebinding entre la verificación y la conexión.
 */
export async function assertPublicHost(host: string, resolver: HostResolver): Promise<PublicHostCheck> {
  const settle = (p: Promise<string[]>) => p.catch(() => [] as string[]);
  const [v4, v6] = await Promise.all([settle(resolver.resolve4(host)), settle(resolver.resolve6(host))]);
  const addresses = [...v4, ...v6];
  if (addresses.length === 0) return { ok: false, reason: 'no_address' };
  if (addresses.some(isBlockedIp)) return { ok: false, reason: 'private_address' };
  return { ok: true, addresses };
}
