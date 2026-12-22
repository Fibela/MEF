/**
 * Infraestructura que muchos clientes sin relación entre sí comparten. Que dos dominios coincidan
 * aquí no prueba que sean del mismo titular: un dominio de phishing puede usar el mismo proveedor.
 *
 * Es una lista acotada de proveedores comunes, no exhaustiva. Microsoft 365 no aparece a propósito:
 * su MX (<dominio>.mail.protection.outlook.com) es propio de cada cliente.
 */
import { BlockList, isIP } from 'node:net';

const SHARED_MX_SUFFIXES = [
  'google.com', 'googlemail.com', // Google Workspace
  'mx.cloudflare.net', // Cloudflare Email Routing
  'zoho.com', 'zoho.eu', 'zoho.in',
  'hostinger.com', 'titan.email',
  'secureserver.net', // GoDaddy
  'registrar-servers.com', // Namecheap
  'improvmx.com', 'forwardemail.net',
  'protonmail.ch', 'messagingengine.com', 'mail.icloud.com',
];

const SHARED_NETWORKS: Array<[string, number, 'ipv4' | 'ipv6']> = [
  // Cloudflare — https://www.cloudflare.com/ips/
  ['103.21.244.0', 22, 'ipv4'], ['103.22.200.0', 22, 'ipv4'], ['103.31.4.0', 22, 'ipv4'],
  ['104.16.0.0', 13, 'ipv4'], ['104.24.0.0', 14, 'ipv4'], ['108.162.192.0', 18, 'ipv4'],
  ['131.0.72.0', 22, 'ipv4'], ['141.101.64.0', 18, 'ipv4'], ['162.158.0.0', 15, 'ipv4'],
  ['172.64.0.0', 13, 'ipv4'], ['173.245.48.0', 20, 'ipv4'], ['188.114.96.0', 20, 'ipv4'],
  ['190.93.240.0', 20, 'ipv4'], ['197.234.240.0', 22, 'ipv4'], ['198.41.128.0', 17, 'ipv4'],
  ['2400:cb00::', 32, 'ipv6'], ['2606:4700::', 32, 'ipv6'], ['2803:f800::', 32, 'ipv6'],
  ['2405:b500::', 32, 'ipv6'], ['2405:8100::', 32, 'ipv6'], ['2a06:98c0::', 29, 'ipv6'],
  ['2c0f:f248::', 32, 'ipv6'],
  // Vercel (rangos observados en sus registros A y cname.vercel-dns.com)
  ['76.76.21.0', 24, 'ipv4'], ['66.33.60.0', 24, 'ipv4'],
  ['216.198.79.0', 24, 'ipv4'], ['64.29.17.0', 24, 'ipv4'],
];

const networks = new BlockList();
for (const [net, prefix, type] of SHARED_NETWORKS) networks.addSubnet(net, prefix, type);

export function isSharedProviderIp(ip: string): boolean {
  const v = isIP(ip);
  return v !== 0 && networks.check(ip, v === 6 ? 'ipv6' : 'ipv4');
}

/** `host` normalizado: minúsculas y sin punto final. */
export function isSharedProviderMx(host: string): boolean {
  return SHARED_MX_SUFFIXES.some((s) => host === s || host.endsWith(`.${s}`));
}
