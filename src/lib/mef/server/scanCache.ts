/** Caché de resultados. Ni los modos ni la cobertura se mezclan: cada consulta pide los suyos. */
import { REPORT_VERSION } from '../report';
import type { ReportSummary } from '../report';
import type { ScanCoverage } from '../runner';
import { createSupabaseCall } from '../supabaseRest';
import type { SupabaseOptions } from '../supabaseRest';
import type { ScanMode } from '../types';
import { SCAN_RULE } from './rateLimit';

export const SCAN_CACHE_TTL_MS = 24 * 3_600_000;
/** Lo que dura la ventana del límite: cubre a quien lo agotó con el escaneo que quedó incompleto. */
export const PARTIAL_CACHE_TTL_MS = SCAN_RULE.windowSeconds * 1000;

/** Un escaneo sin ningún sensor terminado ("none") no se guarda. */
export type CachedCoverage = Exclude<ScanCoverage, 'none'>;

const ttl = (coverage: CachedCoverage) => (coverage === 'full' ? SCAN_CACHE_TTL_MS : PARTIAL_CACHE_TTL_MS);

export interface CachedScan {
  summary: ReportSummary;
  createdAt: Date;
}

export interface ScanCache {
  /** Resultado vigente más reciente del dominio en ese modo y con esa cobertura. */
  get(domain: string, mode: ScanMode, coverage: CachedCoverage): Promise<CachedScan | null>;
  save(summary: ReportSummary): Promise<void>;
}

export function createMemoryScanCache(now: () => number = Date.now): ScanCache {
  const rows = new Map<string, CachedScan>();
  return {
    async get(domain, mode, coverage) {
      const row = rows.get(`${mode}:${coverage}:${domain}`);
      return row && row.createdAt.getTime() > now() - ttl(coverage) ? row : null;
    },
    async save(summary) {
      rows.set(`${summary.mode}:${summary.coverage}:${summary.domain}`, { summary, createdAt: new Date(now()) });
    },
  };
}

export function createSupabaseScanCache(opts: SupabaseOptions, now: () => number = Date.now): ScanCache {
  const call = createSupabaseCall(opts, 'scan_cache_unavailable');
  return {
    async get(domain, mode, coverage) {
      const res = await call('mef_scans', {
        select: 'summary_json,created_at',
        domain: `eq.${domain}`,
        scan_mode: `eq.${mode}`,
        'summary_json->>coverage': `eq.${coverage}`,
        created_at: `gt.${new Date(now() - ttl(coverage)).toISOString()}`,
        order: 'created_at.desc',
        limit: '1',
      }, { method: 'GET' });
      const row = ((await res.json()) as Array<{ summary_json: ReportSummary; created_at: string }>)[0];
      if (row?.summary_json.v !== REPORT_VERSION) return null;
      return { summary: row.summary_json, createdAt: new Date(row.created_at) };
    },
    async save(summary) {
      await call('mef_scans', {}, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Prefer: 'return=minimal' },
        body: JSON.stringify({
          domain: summary.domain, scan_mode: summary.mode, overall_risk: summary.overallRisk, summary_json: summary,
        }),
      });
    },
  };
}
