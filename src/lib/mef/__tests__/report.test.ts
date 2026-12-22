import { describe, expect, it } from 'vitest';
import { toSummary } from '../report';
import { runSensors } from '../runner';
import { createSensorA } from '../sensors/sensorA';
import { createSensorB } from '../sensors/sensorB';
import { createSensorE } from '../sensors/sensorE';
import type { Sensor, SensorOutput } from '../types';
import { fakeDns } from './fakeDns';

const D = 'empresa.com';
const run = async (...sensors: unknown[]) => toSummary(await runSensors(sensors as Sensor[], D, 'verified_full'));
const stub = (id: Sensor['id'], out: Partial<SensorOutput>): Sensor => ({
  id, name: id, run: async () => ({ risk: 'low', findings: [], data: null, ...out }),
});

describe('toSummary', () => {
  it('no deja pasar IPs, servidores de correo ni evidencia en texto', async () => {
    const dns = fakeDns({
      mx: { [D]: [{ exchange: 'mx.privado.net', priority: 1 }] }, a: { 'mx.privado.net': ['93.184.216.34'] },
      txt: { [D]: [['v=spf1 +all']] },
    });
    const s = await run(createSensorA({ dns }), createSensorB({ dns }));
    const text = JSON.stringify(s);
    expect(text).not.toMatch(/93\.184|mx\.privado|evidence|v=spf1/);
    expect(s.sensors[0]!.facts).toMatchObject({ spoofing: 'suplantable' });
    expect(s.sensors[0]!.findings.map((f) => f.code)).toContain('a.spf.permissive');
  });

  it('los datos de un sensor desconocido para el informe no se copian', async () => {
    const s = await run(stub('A', { data: null, findings: [{ code: 'a.x', risk: 'low', evidence: ['secreto'], whyItMattersKey: 'k' }] }));
    expect(s.sensors[0]).toMatchObject({ facts: {}, findings: [{ code: 'a.x', risk: 'low', facts: {} }] });
  });

  const sensorE = (env: Record<string, string>) => createSensorE({
    env,
    fetch: async (url) => (url.includes('xposedornot')
      ? Response.json({ exposedBreaches: [{ breachID: 'Foro', domain: D, breachedDate: '2020-01-01', exposedData: ['Passwords'] }] })
      : new Response(null, { status: 503 })),
  });

  it('Sensor E: una fuente caída no se muestra como cero y solo se acredita la que respondió', async () => {
    const [e] = (await run(sensorE({ MEF_ENABLE_EXTERNAL_BREACHES: 'true', MEF_ENABLE_HUDSON_ROCK: 'true' }))).sensors;
    expect(e!.facts).toEqual({ breaches: 1, employees: 'unavailable', users: 'unavailable' });
    expect(e!.credits).toEqual([{ name: 'XposedOrNot', url: 'https://xposedornot.com' }]);
    expect(e!.findings.find((f) => f.code === 'e.breaches.passwords')!.facts).toEqual({ incidents: ['Foro (2020)'], dataTypes: ['password'] });
    expect(e!.findings.find((f) => f.code === 'e.source.incomplete')!.facts).toEqual({ sources: ['Hudson Rock'] });
  });

  it('Sensor E: con Hudson Rock apagado, el informe no lo menciona', async () => {
    const [e] = (await run(sensorE({ MEF_ENABLE_EXTERNAL_BREACHES: 'true' }))).sensors;
    expect(e!.facts).toEqual({ breaches: 1 });
    expect(e!.findings.map((f) => f.code)).toEqual(['e.breaches.passwords']);
    expect(JSON.stringify(e)).not.toContain('Hudson');
  });

  it('Sensor E: con XposedOrNot apagado, el informe no habla de brechas', async () => {
    const [e] = (await run(createSensorE({
      env: { MEF_ENABLE_HUDSON_ROCK: 'true' }, fetch: async () => Response.json({ employees: 0, users: 2 }),
    }))).sensors;
    expect(e!.facts).toEqual({ employees: 0, users: 2 });
  });
});
