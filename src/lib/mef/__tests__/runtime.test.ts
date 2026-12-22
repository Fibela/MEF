import { describe, expect, it } from 'vitest';
import { defaultSensors } from '../server/runtime';

describe('defaultSensors: interruptores del Sensor E', () => {
  it.each([
    [{}, false],
    [{ MEF_ENABLE_EXTERNAL_BREACHES: 'false', MEF_ENABLE_HUDSON_ROCK: 'false' }, false],
    [{ MEF_ENABLE_EXTERNAL_BREACHES: 'true' }, true],
    [{ MEF_ENABLE_HUDSON_ROCK: 'true' }, true],
  ])('%j → aparece: %s', (env, listed) => {
    const e = defaultSensors(env).find((s) => s.id === 'E');
    expect(e !== undefined).toBe(listed);
    // El sensor usa el mismo env que recibió la API, no otro.
    if (e) expect(e.isApplicable!({ domain: 'empresa.com', mode: 'verified_full' })).toBe(true);
  });
});
