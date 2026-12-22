import { describe, expect, it } from 'vitest';
import { assertPublicHost, isBlockedIp, normalizeDomain } from '../validator';
import { dnsError, fakeDns } from './fakeDns';

describe('normalizeDomain', () => {
  it.each([
    ['PremosCorp.com', 'premoscorp.com'],
    ['  empresa.com.mx. ', 'empresa.com.mx'],
    ['https://premoscorp.com', 'premoscorp.com'],
    ['münchen.de', 'xn--mnchen-3ya.de'],
  ])('acepta %s', (input, out) => expect(normalizeDomain(input)).toBe(out));

  it.each([
    '', 'localhost', 'premoscorp', 'user@premoscorp.com', '127.0.0.1', '[::1]', '::1',
    'premoscorp.com/ruta', 'premoscorp.com:8080', 'http://premoscorp.com/x', '-bad.com', 'bad-.com',
    'a..com', 'foo.local', 'srv.internal', 'x.123', 'ftp://premoscorp.com', 'a'.repeat(64) + '.com', 42,
  ])('rechaza %s', (input) => expect(normalizeDomain(input)).toBeNull());
});

describe('isBlockedIp', () => {
  it.each([
    '127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254',
    '0.0.0.0', '100.64.0.1', '224.0.0.1', '255.255.255.255', '::1', '::', 'fe80::1', 'fc00::1', 'fd12::1',
    '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:10.0.0.1', '64:ff9b::a9fe:a9fe', 'not-an-ip',
    '::ffff:169.254.169.254', '::ffff:c0a8:101', '64:ff9b::10.0.0.1', '64:ff9b::127.0.0.1', // mapeada y NAT64 hacia redes privadas
    '64:ff9b:1::808:808', '2002:7f00:1::', '2002:a9fe:a9fe::1', '2001:0:4136:e378::1', // NAT64 local, 6to4, Teredo
  ])('bloquea %s', (ip) => expect(isBlockedIp(ip)).toBe(true));

  it.each(['8.8.8.8', '172.32.0.1', '1.1.1.1', '2606:4700:4700::1111', '::ffff:8.8.8.8', '64:ff9b::808:808', '64:ff9b::8.8.8.8', '2001:4860:4860::8888'])('permite %s', (ip) =>
    expect(isBlockedIp(ip)).toBe(false),
  );
});

describe('assertPublicHost', () => {
  it('acepta un host con solo IPs públicas', async () => {
    const dns = fakeDns({ a: { 'x.com': ['93.184.216.34'] }, aaaa: { 'x.com': dnsError('ENODATA') } });
    expect(await assertPublicHost('x.com', dns)).toEqual({ ok: true, addresses: ['93.184.216.34'] });
  });
  it('rechaza si cualquier IP es privada (rebinding mixto)', async () => {
    const dns = fakeDns({ a: { 'x.com': ['93.184.216.34', '10.0.0.5'] } });
    expect(await assertPublicHost('x.com', dns)).toEqual({ ok: false, reason: 'private_address' });
  });
  it('rechaza AAAA de loopback', async () => {
    const dns = fakeDns({ aaaa: { 'x.com': ['::1'] } });
    expect(await assertPublicHost('x.com', dns)).toMatchObject({ ok: false, reason: 'private_address' });
  });
  it('rechaza si no resuelve', async () => {
    expect(await assertPublicHost('x.com', fakeDns({}))).toEqual({ ok: false, reason: 'no_address' });
  });
});
