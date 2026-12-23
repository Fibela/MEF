import { maxRisk, riskToLight } from './risk';
import type { RiskLevel, ScanMode, Sensor, SensorResult } from './types';

export const DEFAULT_SENSOR_TIMEOUT_MS = 8_000;

export class SensorTimeoutError extends Error {
  constructor(ms: number) {
    super(`Sensor excedió ${ms} ms`);
    this.name = 'SensorTimeoutError';
  }
}

/**
 * Códigos que los sensores pueden mostrar al frontend. Cualquier otro mensaje se reduce a
 * "sensor_error" para no filtrar detalles internos.
 */
export const PUBLIC_ERROR_CODES: ReadonlySet<string> = new Set([
  'domain_not_found',
  'dns_lookup_failed',
  'github_unreachable',
  'github_rate_limited',
  'github_forbidden',
  'github_bad_token',
  'github_unavailable',
  'github_bad_response',
  // Sensor C (verificado)
  'host_unreachable',
  'blocked_address',
  'checks_inconclusive',
  // Sensor E (verificado y con interruptor)
  'breach_sources_unavailable',
]);

/** Cuántos sensores aplicables terminaron su revisión: todos, algunos o ninguno. Los omitidos no cuentan. */
export type ScanCoverage = 'full' | 'partial' | 'none';

export interface RunOptions {
  timeoutMs?: number;
  now?: () => number;
}

export interface ScanResult {
  domain: string;
  mode: ScanMode;
  /** Riesgo máximo de los sensores que terminaron; null si ninguno terminó (no se revisó nada). */
  overallRisk: RiskLevel | null;
  /** Si no es "full", overallRisk solo refleja lo que sí se pudo revisar. */
  coverage: ScanCoverage;
  results: SensorResult[];
}

function publicErrorCode(reason: unknown): string {
  const message = reason instanceof Error ? reason.message : '';
  return PUBLIC_ERROR_CODES.has(message) ? message : 'sensor_error';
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
      ...(out.incomplete ? { incomplete: true } : {}),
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
      error: isTimeout ? 'timeout' : publicErrorCode(r.reason),
    };
  });

  const applicable = results.filter((r) => r.status !== 'skipped');
  const risks = results.flatMap((r) => (r.risk ? [r.risk] : []));
  const coverage: ScanCoverage =
    risks.length === 0 ? 'none' : risks.length === applicable.length && !results.some((r) => r.incomplete) ? 'full' : 'partial';
  return { domain, mode, overallRisk: risks.length ? maxRisk(risks) : null, coverage, results };
}
