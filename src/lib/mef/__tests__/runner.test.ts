import { describe, expect, it, vi } from 'vitest';
import { runSensors } from '../runner';
import type { Sensor } from '../types';

const ok = (id: Sensor['id'], risk: 'low' | 'high'): Sensor => ({
  id, name: `s${id}`, run: async () => ({ risk, findings: [], data: { n: 1 } }),
});

describe('runSensors', () => {
  it('ejecuta en paralelo y agrega el riesgo máximo', async () => {
    const r = await runSensors([ok('A', 'low'), ok('B', 'high')], 'x.com', 'public_passive');
    expect(r.overallRisk).toBe('high');
    expect(r.results.map((x) => [x.sensor, x.status, x.light])).toEqual([['A', 'ok', 'green'], ['B', 'ok', 'red']]);
  });

  it('aísla errores sin filtrar el mensaje interno', async () => {
    const bad: Sensor = { id: 'B', name: 'b', run: async () => { throw new Error('detalle interno 10.0.0.1'); } };
    const r = await runSensors([ok('A', 'low'), bad], 'x.com', 'public_passive');
    expect(r.results[1]).toMatchObject({ status: 'error', risk: null, error: 'sensor_error' });
    expect(r.overallRisk).toBe('low');
  });

  it('marca timeout a los 8 s por defecto y aborta la señal', async () => {
    vi.useFakeTimers();
    let aborted = false;
    const slow: Sensor = {
      id: 'D', name: 'd',
      run: ({ signal }) => new Promise((resolve) => {
        signal.addEventListener('abort', () => { aborted = true; });
        setTimeout(() => resolve({ risk: 'critical', findings: [], data: null }), 20_000);
      }),
    };
    const p = runSensors([slow, ok('A', 'low')], 'x.com', 'public_passive');
    await vi.advanceTimersByTimeAsync(7_999);
    expect(aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const r = await p;
    vi.useRealTimers();
    expect(aborted).toBe(true);
    expect(r.results[0]).toMatchObject({ sensor: 'D', status: 'timeout', risk: null, error: 'timeout' });
    expect(r.results[1]!.status).toBe('ok');
    expect(r.overallRisk).toBe('low');
  });

  it('omite sensores no aplicables al modo', async () => {
    const c: Sensor = { ...ok('C', 'high'), isApplicable: ({ mode }) => mode === 'verified_full' };
    const pub = await runSensors([c], 'x.com', 'public_passive');
    expect(pub.results[0]!.status).toBe('skipped');
    const ver = await runSensors([c], 'x.com', 'verified_full');
    expect(ver.results[0]!.status).toBe('ok');
  });
});
