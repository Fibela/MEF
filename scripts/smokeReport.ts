import type { ScanResult, SensorAData, SensorBData, SensorDData, SensorResult } from '../src/lib/mef';

export interface SmokeCase {
  label: string;
  scan: ScanResult;
  problems: string[];
}

/** Qué impide dar por buena la prueba. Un hallazgo de riesgo no es un problema: es el resultado. */
export function evaluateScan(scan: ScanResult, expectNotFound: boolean): string[] {
  return scan.results.flatMap((r) => {
    const outcome = r.error ?? r.status;
    if (expectNotFound && r.sensor === 'A') {
      return outcome === 'domain_not_found' ? [] : [`A: se esperaba domain_not_found y terminó en ${outcome}`];
    }
    return r.status === 'ok' ? [] : [`${r.sensor}: ${outcome}`];
  });
}

/** Solo conteos y estados: ni IPs ni nombres de dominios parecidos. */
function summarize(r: SensorResult): string {
  if (r.status !== 'ok') return r.error ?? r.status;
  if (r.sensor === 'A') {
    const d = r.data as SensorAData;
    const lists = new Map<string, string>();
    for (const c of d.blacklist.checks) {
      const v = c.listed === null ? 'indeterminado' : c.listed ? 'listado' : 'limpio';
      if (v !== 'limpio' || !lists.has(c.list)) lists.set(c.list, v);
    }
    return `${d.spoofing}; listas negras: ${d.blacklist.status} (${[...lists].map(([l, v]) => `${l}: ${v}`).join(', ')})`;
  }
  if (r.sensor === 'B') {
    const d = r.data as SensorBData;
    return `${d.activeCount} de ${d.generated} activas; con correo ajeno: ${d.mailCapableCount}; mismo titular: ${d.sharedInfrastructureCount}; mismo proveedor: ${d.sharedProviderCount}; sin respuesta: ${d.failedCount}`;
  }
  const d = r.data as SensorDData;
  return `${d.totalCount} repositorios; ${d.authenticated ? 'con' : 'sin'} token${d.incomplete ? '; búsqueda incompleta' : ''}`;
}

export function renderReport(cases: SmokeCase[], resolver: string): string {
  const rows = cases.flatMap(({ label, scan }) =>
    scan.results.map((r) =>
      `| ${label} | ${r.sensor} | ${r.status} | ${r.risk ?? '-'} | ${r.durationMs} | ${summarize(r)} | ${r.findings.map((f) => f.code).join(', ') || '-'} |`),
  );
  const totals = cases.map(({ label, scan, problems }) =>
    `- ${problems.length ? 'FALLA' : 'PASA'} **${label}**: riesgo ${scan.overallRisk ?? 'sin determinar'}, cobertura ${scan.coverage}${problems.length ? ` (${problems.join('; ')})` : ''}`);
  return [
    `## MEF smoke: DNS ${resolver}, Node ${process.versions.node}`, '',
    ...totals, '',
    '| Dominio | Sensor | Estado | Riesgo | ms | Resumen | Hallazgos |',
    '|---|---|---|---|---|---|---|',
    ...rows, '',
  ].join('\n');
}
