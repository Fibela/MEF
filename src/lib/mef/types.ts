/**
 * Contrato común de los sensores MEF.
 *
 * Reglas que este contrato hace cumplir por diseño:
 *  - Solo metadatos agregados y no sensibles (nada de PII, credenciales ni contenido de archivos).
 *  - Cada hallazgo dice QUÉ falla, la EVIDENCIA resumida y POR QUÉ importa.
 *    No existe un campo de remediación: eso pertenece al servicio de Revisión con Guía.
 */

export type SensorId = 'A' | 'B' | 'C' | 'D' | 'E';

/** Modo de escaneo (coincide con mef_scans.scan_mode). */
export type ScanMode = 'public_passive' | 'verified_full';

/** Nivel de riesgo (coincide con mef_scans.overall_risk). */
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

/** Semáforo para la UI. */
export type TrafficLight = 'green' | 'yellow' | 'red';

/**
 * Estado de ejecución del sensor.
 *  - ok:      terminó y sus conclusiones son válidas.
 *  - error:   falló de forma inesperada.
 *  - timeout: superó el tiempo máximo (8 s por defecto).
 *  - skipped: no aplica en este modo (p. ej. requiere verificación §5 o está apagado).
 */
export type SensorStatus = 'ok' | 'error' | 'timeout' | 'skipped';

export interface Finding {
  /** Código estable, apto como llave i18n (p. ej. "a.dmarc.missing"). */
  code: string;
  risk: RiskLevel;
  /** Evidencia resumida y no sensible (registros DNS públicos, conteos). */
  evidence: string[];
  /** Llave i18n que explica por qué importa (sin pasos técnicos de corrección). */
  whyItMattersKey: string;
}

export interface SensorResult<TData = unknown> {
  sensor: SensorId;
  /** Nombre técnico del sensor (no traducido). */
  name: string;
  status: SensorStatus;
  /** Riesgo agregado del sensor; null si no terminó (error/timeout/skipped). */
  risk: RiskLevel | null;
  light: TrafficLight | null;
  findings: Finding[];
  /** Datos estructurados propios de cada sensor (solo metadatos agregados). */
  data: TData | null;
  durationMs: number;
  /** El sensor terminó sin alcanzar a revisar todo: la cobertura del escaneo es parcial. */
  incomplete?: boolean;
  /** Código de error (ver PUBLIC_ERROR_CODES en runner.ts), nunca con datos de terceros. */
  error?: string;
}

export interface SensorContext {
  /** Dominio ya normalizado (minúsculas, sin punto final, ASCII/punycode). */
  domain: string;
  mode: ScanMode;
  /** Se aborta cuando el runner declara timeout. */
  signal: AbortSignal;
}

/** Lo que un sensor devuelve; el runner completa sensor, name, status y durationMs. */
export interface SensorOutput<TData = unknown> {
  risk: RiskLevel;
  findings: Finding[];
  data: TData;
  /** true si se acabó el tiempo y las conclusiones solo cubren lo que sí se revisó. */
  incomplete?: boolean;
}

export interface Sensor<TData = unknown> {
  id: SensorId;
  name: string;
  /** Si es false, el runner lo marca como skipped. */
  isApplicable?(ctx: Omit<SensorContext, 'signal'>): boolean;
  run(ctx: SensorContext): Promise<SensorOutput<TData>>;
}
