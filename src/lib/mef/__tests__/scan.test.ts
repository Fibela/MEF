import { describe, expect, it } from 'vitest';
import type { HttpProbe } from '../httpProbe';
import { runMefScan } from '../scan';
import { createSensorC } from '../sensors/sensorC';
import type { Sensor } from '../types';
import { confirmDomainVerification, createChallenge } from '../verification';
import { fakeDns } from './fakeDns';
import { memoryStore } from './memoryStore';

const D = 'empresa.com';

async function setup() {
  const c = createChallenge(D)!;
  const dns = fakeDns({ a: { [D]: ['93.184.216.34'] }, txt: { [D]: [[c.txtValue]] } });
  const store = memoryStore();
  await confirmDomainVerification({ domain: D, accessKey: c.accessKey, dns, store });
  const requests: string[] = [];
  const probe: HttpProbe = async (u) => {
    requests.push(u.pathname);
    return { status: 404, contentType: null, contentEncoding: null, location: null, body: Buffer.alloc(0) };
  };
  const passive: Sensor = { id: 'A', name: 'a', run: async () => ({ risk: 'medium', findings: [], data: null }) };
  return { dns, store, requests, accessKey: c.accessKey, sensors: [passive, createSensorC({ dns, probe, minGapMs: 0 })] };
}
const statuses = (r: { results: Array<{ status: string }> }) => r.results.map((x) => x.status);

describe('runMefScan: public_passive frente a verified_full', () => {
  it('sin llave corre en modo público y Sensor C no toca el sitio', async () => {
    const s = await setup();
    const r = (await runMefScan({ ...s, accessKey: undefined, domain: D }))!;
    expect(r).toMatchObject({ mode: 'public_passive', verification: 'not_requested', overallRisk: 'medium' });
    expect(statuses(r)).toEqual(['ok', 'skipped']);
    expect(s.requests).toEqual([]);
  });

  it('con verificación vigente corre en modo completo', async () => {
    const s = await setup();
    const r = (await runMefScan({ ...s, domain: 'EMPRESA.com.' }))!;
    expect(r).toMatchObject({ domain: D, mode: 'verified_full', verification: 'verified' });
    expect(statuses(r)).toEqual(['ok', 'ok']);
    expect(new Set(s.requests).size).toBe(7);
  });

  it('con llave ajena baja a modo público y dice por qué', async () => {
    const s = await setup();
    const r = (await runMefScan({ ...s, accessKey: createChallenge(D)!.accessKey, domain: D }))!;
    expect(r).toMatchObject({ mode: 'public_passive', verification: 'not_verified' });
    expect(s.requests).toEqual([]);
  });

  it('la verificación del dominio raíz no habilita un subdominio', async () => {
    const s = await setup();
    expect(await runMefScan({ ...s, domain: `app.${D}` })).toMatchObject({ mode: 'public_passive', verification: 'not_verified' });
    expect(s.requests).toEqual([]);
  });

  it('rechaza dominios inválidos', async () => {
    expect(await runMefScan({ ...(await setup()), domain: '10.0.0.1' })).toBeNull();
  });
});
