/**
 * Prueba en vivo de los sensores A, B y D con DNS y GitHub reales: npm run mef:smoke [dominio...]
 *
 * Variables opcionales:
 *  - MEF_SMOKE_DOMAINS: dominios separados por comas o espacios.
 *  - MEF_DNS_SERVERS:   resolvedores separados por comas (por defecto, los del sistema).
 *  - MEF_SMOKE_SKIP_GITHUB: 1 para omitir el Sensor D (repetirlo agota el límite secundario de GitHub).
 *  - GITHUB_TOKEN:      sube el límite de búsquedas del Sensor D.
 */
import { appendFileSync } from 'node:fs';
import { createSensorA, createSensorB, createSensorD, normalizeDomain, runSensors, type Sensor } from '../src/lib/mef';
import { evaluateScan, renderReport, type SmokeCase } from './smokeReport';

const DEFAULT_DOMAINS = ['premoscorp.com', 'google.com', 'github.com'];
const split = (s: string | undefined) => (s ?? '').split(/[\s,]+/).filter(Boolean);

const requested = process.argv.length > 2 ? process.argv.slice(2) : split(process.env.MEF_SMOKE_DOMAINS);
const domains = (requested.length ? requested : DEFAULT_DOMAINS).map((input) => {
  const d = normalizeDomain(input);
  if (!d) throw new Error(`Dominio no válido: ${JSON.stringify(input)}`);
  return d;
});
const servers = split(process.env.MEF_DNS_SERVERS);
const dnsOnly = [createSensorA({ dnsServers: servers }), createSensorB({ dnsServers: servers })] as Sensor[];
const withGitHub = process.env.MEF_SMOKE_SKIP_GITHUB !== '1';
const all = withGitHub ? [...dnsOnly, createSensorD() as Sensor] : dnsOnly;

async function check(label: string, sensors: Sensor[], domain: string, expectNotFound = false): Promise<SmokeCase> {
  const scan = await runSensors(sensors, domain, 'public_passive');
  return { label, scan, problems: evaluateScan(scan, expectNotFound) };
}

const cases: SmokeCase[] = [];
// Uno por uno, para no saturar las listas negras ni la búsqueda de GitHub.
for (const d of domains) cases.push(await check(d, all, d));
cases.push(await check(`www.${domains[0]}`, dnsOnly, `www.${domains[0]}`));
cases.push(await check('dominio inexistente', dnsOnly.slice(0, 1), `mef-smoke-${Date.now().toString(36)}.com`, true));
if (withGitHub && process.env.GITHUB_TOKEN) {
  cases.push(await check(`${domains[0]} (GitHub sin token)`, [createSensorD({ token: '' }) as Sensor], domains[0]!));
}

const report = renderReport(cases, servers.join(', ') || 'del sistema');
console.log(report);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, report);
process.exitCode = cases.some((c) => c.problems.length) ? 1 : 0;
