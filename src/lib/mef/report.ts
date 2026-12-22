/**
 * Informe para el frontend y para mef_scans.summary_json.
 *
 * Es una lista blanca: de cada sensor solo pasan estado, semáforo, códigos y los datos nombrados aquí.
 * No pasan la evidencia en texto (está en español y puede traer IPs), servidores de correo ni registros DNS.
 */
import type { SensorAData } from './sensors/sensorA';
import type { SensorBData, VariantCheck } from './sensors/sensorB';
import type { SensorCData } from './sensors/sensorC';
import type { SensorDData } from './sensors/sensorD';
import { BREACH_SOURCE_CREDITS } from './sensors/sensorE';
import type { BreachSource, SensorEData } from './sensors/sensorE';
import type { ScanCoverage, ScanResult } from './runner';
import type { MefScanResult } from './scan';
import type { RiskLevel, ScanMode, SensorId, SensorResult, SensorStatus, TrafficLight } from './types';

/** Cada llave tiene su etiqueta en mef.fact.*; los textos con valores fijos, en mef.value.*. */
export type Facts = Record<string, number | string | string[]>;

export interface ReportFinding {
  code: string;
  risk: RiskLevel;
  facts: Facts;
}

export interface ReportSensor {
  sensor: SensorId;
  status: SensorStatus;
  risk: RiskLevel | null;
  light: TrafficLight | null;
  /** Conclusiones del sensor, también cuando no hay hallazgos. */
  facts: Facts;
  findings: ReportFinding[];
  /** Fuentes externas que hay que acreditar junto a los datos. */
  credits?: Array<{ name: string; url: string }>;
  error?: string;
}

/** Lo que se guarda en caché. Subir REPORT_VERSION si cambia la forma: lo anterior se ignora. */
export const REPORT_VERSION = 1;
export interface ReportSummary {
  v: number;
  domain: string;
  mode: ScanMode;
  overallRisk: RiskLevel | null;
  coverage: ScanCoverage;
  sensors: ReportSensor[];
}

export interface MefReport extends ReportSummary {
  verification: MefScanResult['verification'];
  scannedAt: string;
  cached: boolean;
}

interface Extractor {
  facts(data: unknown): Facts;
  finding(code: string, data: unknown): Facts;
}

const names = (checked: VariantCheck[], keep: (c: VariantCheck) => boolean) => checked.filter(keep).map((c) => c.domain);
const foreign = (c: VariantCheck) => c.active && !c.sharesInfrastructure && !c.sharesProviderOnly;

const EXTRACTORS: Partial<Record<SensorId, Extractor>> = {
  A: {
    facts: (data): Facts => {
      const d = data as SensorAData;
      return { spoofing: d.spoofing, blacklist: d.blacklist.status };
    },
    finding: (code, data): Facts => {
      const d = data as SensorAData;
      const lists = (listed: boolean | null) => [...new Set(d.blacklist.checks.filter((c) => c.listed === listed).map((c) => c.list))];
      switch (code) {
        case 'a.dmarc.multiple': return { records: d.dmarc.recordCount };
        case 'a.dmarc.partial_pct': return { coveredPct: d.dmarc.pct };
        case 'a.spf.multiple': return { records: d.spf.recordCount };
        case 'a.spf.too_many_lookups': return { lookups: d.spf.lookupMechanisms };
        case 'a.blacklist.listed': return { lists: lists(true) };
        case 'a.blacklist.indeterminate': return { lists: lists(null) };
        default: return {};
      }
    },
  },
  B: {
    facts: (data): Facts => {
      const d = data as SensorBData;
      return { variants: d.generated, active: d.activeCount };
    },
    finding: (code, data): Facts => {
      const d = data as SensorBData;
      switch (code) {
        case 'b.lookalike.mail_capable': return { domains: names(d.checked, (c) => foreign(c) && c.hasMx) };
        case 'b.lookalike.active': return { domains: names(d.checked, (c) => foreign(c) && !c.hasMx) };
        case 'b.lookalike.shared_provider': return { domains: names(d.checked, (c) => c.sharesProviderOnly) };
        case 'b.lookalike.same_owner': return { domains: names(d.checked, (c) => c.active && c.sharesInfrastructure) };
        case 'b.lookup.partial': return { unresolved: d.failedCount };
        default: return {};
      }
    },
  },
  C: {
    facts: (data): Facts => {
      const d = data as SensorCData;
      return d.web === 'none' ? { web: 'none' } : { checked: d.checked, exposed: d.exposedCount };
    },
    finding: (code, data): Facts => {
      const d = data as SensorCData;
      if (code === 'c.inconclusive') return { unresolved: d.inconclusive };
      const category = code.replace('c.exposed.', '') as keyof SensorCData['exposedByCategory'];
      return { exposed: d.exposedByCategory[category] ?? 0 };
    },
  },
  D: {
    facts: (data) => ({ repos: (data as SensorDData).totalCount }),
    finding: (_code, data) => {
      const d = data as SensorDData;
      return { recent: d.recentlyPushed, forks: d.forks };
    },
  },
  E: {
    // "unavailable" cuando la fuente no respondió: no debe verse como cero.
    facts: (data): Facts => {
      const { sources, breaches, infostealers } = data as SensorEData;
      return {
        ...(sources.xposedornot === 'not_queried' ? {} : { breaches: breaches?.count ?? 'unavailable' }),
        ...(sources.hudsonrock === 'not_queried'
          ? {}
          : { employees: infostealers?.employees ?? 'unavailable', users: infostealers?.users ?? 'unavailable' }),
      };
    },
    finding: (code, data): Facts => {
      const { sources, breaches, infostealers } = data as SensorEData;
      const month = (m: string | null | undefined): Facts => (m ? { lastMonth: m } : {});
      switch (code) {
        case 'e.breaches.known':
        case 'e.breaches.passwords': return {
          incidents: (breaches?.items ?? []).map((b) => (b.year ? `${b.name} (${b.year})` : b.name)),
          dataTypes: [...new Set((breaches?.items ?? []).flatMap((b) => b.dataTypes))],
          ...(breaches?.unnamed ? { unnamed: breaches.unnamed } : {}),
        };
        case 'e.infostealers.employees': return month(infostealers?.lastEmployeeMonth);
        case 'e.infostealers.users': return month(infostealers?.lastUserMonth);
        case 'e.source.incomplete': return { sources: sourceNames(sources, false) };
        default: return {};
      }
    },
  },
};

const sourceNames = (sources: SensorEData['sources'], ok: boolean) =>
  (Object.keys(sources) as BreachSource[]).filter((s) => (sources[s] === 'ok') === ok).map((s) => BREACH_SOURCE_CREDITS[s].name);

function credits(r: SensorResult): Pick<ReportSensor, 'credits'> {
  if (r.sensor !== 'E' || r.status !== 'ok' || !r.data) return {};
  const used = sourceNames((r.data as SensorEData).sources, true);
  return { credits: Object.values(BREACH_SOURCE_CREDITS).filter((c) => used.includes(c.name)) };
}

function toSensor(r: SensorResult): ReportSensor {
  const x = EXTRACTORS[r.sensor];
  const ok = r.status === 'ok' && r.data !== null && x !== undefined;
  return {
    sensor: r.sensor,
    status: r.status,
    risk: r.risk,
    light: r.light,
    facts: ok ? x.facts(r.data) : {},
    findings: r.findings.map((f) => ({ code: f.code, risk: f.risk, facts: ok ? x.finding(f.code, r.data) : {} })),
    ...credits(r),
    ...(r.error ? { error: r.error } : {}),
  };
}

export function toSummary(scan: ScanResult): ReportSummary {
  return {
    v: REPORT_VERSION,
    domain: scan.domain,
    mode: scan.mode,
    overallRisk: scan.overallRisk,
    coverage: scan.coverage,
    sensors: scan.results.map(toSensor),
  };
}
