/** Caché de resultados de 24 h. Los modos nunca se mezclan: cada consulta pide uno. */
import { REPORT_VERSION } from '../report';
import type { ReportSummary } from '../report';
import { createSupabaseCall } from '../supabaseRest';
import type { SupabaseOptions } from '../supabaseRest';
import type { ScanMode } from '../types';

export const SCAN_CACHE_TTL_MS = 24 * 3_600_000;

export interface CachedScan {
  summary: ReportSummary;
  createdAt: Date;
}

export interface ScanCache {
  /** Resultado vigente más reciente del dominio en ese modo. */
  get(domain: string, mode: ScanMode): Promise<CachedScan | null>;
  save(summary: ReportSummary): Promise<void>;
}

export function createMemoryScanCache(now: () => number = Date.now): ScanCache {
  const rows = new Map<string, CachedScan>();
  return {
    async get(domain, mode) {
      const row = rows.get(`${mode}:${domain}`);
      return row && row.createdAt.getTime() > now() - SCAN_CACHE_TTL_MS ? row : null;
    },
    async save(summary) {
      rows.set(`${summary.mode}:${summary.domain}`, { summary, createdAt: new Date(now()) });
    },
  };
}

export function createSupabaseScanCache(opts: SupabaseOptions, now: () => number = Date.now): ScanCache {
  const call = createSupabaseCall(opts, 'scan_cache_unavailable');
  return {
    async get(domain, mode) {
      const res = await call('mef_scans', {
        select: 'summary_json,created_at',
        domain: `eq.${domain}`,
        scan_mode: `eq.${mode}`,
        created_at: `gt.${new Date(now() - SCAN_CACHE_TTL_MS).toISOString()}`,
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
