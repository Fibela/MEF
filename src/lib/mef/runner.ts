import { maxRisk, riskToLight } from './risk';
import type { RiskLevel, ScanMode, Sensor, SensorResult } from './types';

export const DEFAULT_SENSOR_TIMEOUT_MS = 8_000;

export class SensorTimeoutError extends Error {
  constructor(ms: number) {
    super(`Sensor excedió ${ms} ms`);
    this.name = 'SensorTimeoutError';
  }
}

export interface RunOptions {
  timeoutMs?: number;
  now?: () => number;
}

export interface ScanResult {
  domain: string;
  mode: ScanMode;
  overallRisk: RiskLevel;
  results: SensorResult[];
}

async function runOne(
  sensor: Sensor,
  domain: string,
  mode: ScanMode,
  timeoutMs: number,
  now: () => number,
): Promise<SensorResult> {
  const base = { sensor: sensor.id, name: sensor.name };
  const started = now();

  if (sensor.isApplicable && !sensor.isApplicable({ domain, mode })) {
    return { ...base, status: 'skipped', risk: null, light: null, findings: [], data: null, durationMs: 0 };
  }

  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new SensorTimeoutError(timeoutMs));
    }, timeoutMs);
  });

  try {
    const out = await Promise.race([sensor.run({ domain, mode, signal: controller.signal }), timeout]);
    return {
      ...base,
      status: 'ok',
      risk: out.risk,
      light: riskToLight(out.risk),
      findings: out.findings,
      data: out.data,
      durationMs: now() - started,
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Ejecuta los sensores en paralelo con Promise.allSettled y un timeout estricto por sensor.
 * Un sensor que falla o se agota nunca tumba el escaneo completo.
 */
export async function runSensors(
  sensors: Sensor[],
  domain: string,
  mode: ScanMode,
  opts: RunOptions = {},
): Promise<ScanResult> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_SENSOR_TIMEOUT_MS;
  const now = opts.now ?? Date.now;
  const startedAt = sensors.map(() => now());

  const settled = await Promise.allSettled(
    sensors.map((s) => runOne(s, domain, mode, timeoutMs, now)),
  );

  const results: SensorResult[] = settled.map((r, i) => {
    if (r.status === 'fulfilled') return r.value;
    const s = sensors[i]!;
    const isTimeout = r.reason instanceof SensorTimeoutError;
    return {
      sensor: s.id,
      name: s.name,
      status: isTimeout ? 'timeout' : 'error',
      risk: null,
      light: null,
      findings: [],
      data: null,
      durationMs: now() - startedAt[i]!,
      // Mensaje genérico: no se propagan detalles internos al frontend.
      error: isTimeout ? 'timeout' : 'sensor_error',
    };
  });

  const overallRisk = maxRisk(results.flatMap((r) => (r.risk ? [r.risk] : [])));
  return { domain, mode, overallRisk, results };
}
