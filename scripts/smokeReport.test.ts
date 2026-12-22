import { describe, expect, it } from 'vitest';
import type { ScanResult } from '../src/lib/mef';
import { evaluateScan, renderReport, type SmokeCase } from './smokeReport';

const base = { light: null, findings: [], data: null, durationMs: 5 };
const scan = (results: Array<Record<string, unknown>>): ScanResult =>
  ({ domain: 'x.com', mode: 'public_passive', overallRisk: 'low', coverage: 'full', results: results.map((r) => ({ ...base, ...r })) }) as unknown as ScanResult;
const ok = (sensor: string, extra = {}) => ({ sensor, status: 'ok', risk: 'low', ...extra });

describe('evaluateScan', () => {
  it('pasa si todos los sensores terminan', () => expect(evaluateScan(scan([ok('A'), ok('B'), ok('D')]), false)).toEqual([]));
  it('falla y nombra cada sensor que no termina', () =>
    expect(evaluateScan(scan([ok('A'), { sensor: 'D', status: 'error', error: 'github_rate_limited' }]), false)).toEqual(['D: github_rate_limited']));
  it('dominio inexistente: exige domain_not_found en A', () => {
    expect(evaluateScan(scan([{ sensor: 'A', status: 'error', error: 'domain_not_found' }, ok('B')]), true)).toEqual([]);
    expect(evaluateScan(scan([ok('A'), ok('B')]), true)).toEqual(['A: se esperaba domain_not_found y terminó en ok']);
  });
});

describe('renderReport', () => {
  it('resume solo con conteos y códigos: el registro de Actions es público', () => {
    const c: SmokeCase = {
      label: 'x.com', problems: [],
      scan: scan([
        ok('A', { findings: [{ code: 'a.spf.missing', evidence: ['45.1.1.1 en zen'] }], data: { spoofing: 'parcial', blacklist: { status: 'limpio', checks: [{ list: 'zen', subject: '45.1.1.1', listed: false }] } } }),
        ok('B', { findings: [{ code: 'b.lookalike.active', evidence: ['xx.com: resuelve'] }], data: { generated: 25, activeCount: 1, failedCount: 0, checked: [{ domain: 'xx.com' }] } }),
      ]),
    };
    const md = renderReport([c], 'sistema');
    expect(md).toContain('parcial');
    expect(md).toContain('a.spf.missing');
    expect(md).toContain('1 de 25 activas');
    expect(md).not.toContain('45.1.1.1');
    expect(md).not.toContain('xx.com');
  });
});
