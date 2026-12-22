import { describe, expect, it } from 'vitest';
import {
  VERIFICATION_TTL_MS, authorizeVerifiedScan, confirmDomainVerification, createChallenge, deriveTxtToken,
} from '../verification';
import type { VerificationStore } from '../verification';
import { dnsError, fakeDns } from './fakeDns';
import { memoryStore } from './memoryStore';

const NOW = Date.parse('2026-12-22T00:00:00Z');


const withTxt = (domain: string, ...values: string[]) => fakeDns({ txt: { [domain]: values.map((v) => [v]) } });

describe('createChallenge', () => {
  it('entrega un TXT con prefijo premos-verify= que no revela la llave de acceso', () => {
    const c = createChallenge('Empresa.com')!;
    expect(c.txtName).toBe('empresa.com');
    expect(c.txtValue).toMatch(/^premos-verify=[0-9a-f]{64}$/);
    expect(c.txtValue).toBe(`premos-verify=${deriveTxtToken('empresa.com', c.accessKey)}`);
    expect(c.txtValue).not.toContain(c.accessKey);
  });

  it('genera llaves distintas en cada solicitud y rechaza dominios inválidos', () => {
    expect(createChallenge('empresa.com')!.accessKey).not.toBe(createChallenge('empresa.com')!.accessKey);
    expect(createChallenge('127.0.0.1')).toBeNull();
    expect(createChallenge('persona@empresa.com')).toBeNull();
  });

  it('la misma llave produce otro token en otro dominio', () => {
    const { accessKey } = createChallenge('a.com')!;
    expect(deriveTxtToken('a.com', accessKey)).not.toBe(deriveTxtToken('b.com', accessKey));
  });
});

describe('confirmDomainVerification', () => {
  it('guarda solo el token público y las fechas cuando el TXT coincide', async () => {
    const store = memoryStore();
    const c = createChallenge('empresa.com')!;
    const dns = withTxt('empresa.com', 'v=spf1 -all', c.txtValue);
    const r = await confirmDomainVerification({ domain: 'empresa.com', accessKey: c.accessKey, dns, store, now: () => NOW });
    expect(r).toEqual({ status: 'verified', expiresAt: new Date(NOW + VERIFICATION_TTL_MS) });
    const row = store.rows.get('empresa.com')!;
    expect(row).toEqual({
      domain: 'empresa.com', txtToken: deriveTxtToken('empresa.com', c.accessKey),
      verifiedAt: new Date(NOW), expiresAt: new Date(NOW + VERIFICATION_TTL_MS),
    });
    expect(JSON.stringify(row)).not.toContain(c.accessKey);
  });

  it('une los fragmentos de un TXT partido', async () => {
    const c = createChallenge('empresa.com')!;
    const dns = fakeDns({ txt: { 'empresa.com': [[c.txtValue.slice(0, 20), c.txtValue.slice(20)]] } });
    const r = await confirmDomainVerification({ domain: 'empresa.com', accessKey: c.accessKey, dns, store: memoryStore() });
    expect(r.status).toBe('verified');
  });

  it.each([
    ['sin registro TXT', fakeDns({}), 'txt_not_found'],
    ['con el token de otra persona', withTxt('empresa.com', createChallenge('empresa.com')!.txtValue), 'txt_not_found'],
    ['con fallo de DNS', fakeDns({ txt: { 'empresa.com': dnsError('ESERVFAIL') } }), 'dns_error'],
  ])('no guarda nada %s', async (_n, dns, status) => {
    const store = memoryStore();
    const { accessKey } = createChallenge('empresa.com')!;
    expect((await confirmDomainVerification({ domain: 'empresa.com', accessKey, dns, store })).status).toBe(status);
    expect(store.rows.size).toBe(0);
  });

  it('un TXT en el dominio raíz no verifica un subdominio ni al revés', async () => {
    const c = createChallenge('empresa.com')!;
    const dns = withTxt('empresa.com', c.txtValue);
    const r = await confirmDomainVerification({ domain: 'app.empresa.com', accessKey: c.accessKey, dns, store: memoryStore() });
    expect(r.status).toBe('txt_not_found');
  });

  it('rechaza llaves mal formadas sin consultar DNS', async () => {
    const dns = fakeDns({});
    const r = await confirmDomainVerification({ domain: 'empresa.com', accessKey: 'x', dns, store: memoryStore() });
    expect(r.status).toBe('invalid_request');
    expect(dns.queries).toEqual([]);
  });
});

describe('authorizeVerifiedScan', () => {
  async function verified() {
    const store = memoryStore();
    const c = createChallenge('empresa.com')!;
    const dns = withTxt('empresa.com', c.txtValue);
    await confirmDomainVerification({ domain: 'empresa.com', accessKey: c.accessKey, dns, store, now: () => NOW });
    return { store, dns, domain: 'empresa.com', accessKey: c.accessKey, now: () => NOW + 1000 };
  }

  it('autoriza a quien verificó', async () => {
    expect(await authorizeVerifiedScan(await verified())).toEqual({ authorized: true });
  });

  it('no autoriza a un tercero aunque el dominio esté verificado y el TXT sea público', async () => {
    const v = await verified();
    const stranger = createChallenge('empresa.com')!.accessKey;
    expect(await authorizeVerifiedScan({ ...v, accessKey: stranger })).toEqual({ authorized: false, reason: 'not_verified' });
    const publicToken = v.store.rows.get('empresa.com')!.txtToken;
    expect(await authorizeVerifiedScan({ ...v, accessKey: publicToken })).toMatchObject({ authorized: false });
  });

  it('caduca y exige volver a verificar', async () => {
    const v = await verified();
    expect(await authorizeVerifiedScan({ ...v, now: () => NOW + VERIFICATION_TTL_MS })).toEqual({ authorized: false, reason: 'expired' });
  });

  it('retirar el TXT revoca de inmediato, y un fallo de DNS o de base de datos no autoriza', async () => {
    const v = await verified();
    expect(await authorizeVerifiedScan({ ...v, dns: fakeDns({}) })).toEqual({ authorized: false, reason: 'txt_not_found' });
    const broken = fakeDns({ txt: { 'empresa.com': dnsError('ETIMEOUT') } });
    expect(await authorizeVerifiedScan({ ...v, dns: broken })).toEqual({ authorized: false, reason: 'dns_error' });
    const store: VerificationStore = { get: async () => { throw new Error('db'); }, save: async () => {} };
    expect(await authorizeVerifiedScan({ ...v, store })).toEqual({ authorized: false, reason: 'store_error' });
  });
});
