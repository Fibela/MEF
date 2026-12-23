import { afterEach, describe, expect, it, vi } from 'vitest';
import type { MefDns } from '../dns';
import { runSensors } from '../runner';
import { analyzeTyposquatting, createSensorB, generateVariants, MAX_VARIANTS, MIN_VARIANTS, splitDomain } from '../sensors/sensorB';
import { dnsError, fakeDns } from './fakeDns';

const D = 'premoscorp.com';

describe('splitDomain', () => {
  it.each([
    ['premoscorp.com', { prefix: '', label: 'premoscorp', suffix: 'com' }],
    ['empresa.com.mx', { prefix: '', label: 'empresa', suffix: 'com.mx' }],
    ['mail.empresa.com.mx', { prefix: 'mail', label: 'empresa', suffix: 'com.mx' }],
    ['empresa.mx', { prefix: '', label: 'empresa', suffix: 'mx' }],
  ])('%s', (d, out) => expect(splitDomain(d)).toEqual(out));
});

describe('generateVariants', () => {
  const valid = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

  it.each(['premoscorp.com', 'empresa.com.mx', 'bancomer.mx', 'abc.net', 'ab.com'])('%s: entre 15 y 25, únicas, válidas, sin el original', (d) => {
    const v = generateVariants(d);
    expect(v.length).toBeGreaterThanOrEqual(MIN_VARIANTS);
    expect(v.length).toBeLessThanOrEqual(MAX_VARIANTS);
    expect(new Set(v.map((x) => x.domain)).size).toBe(v.length);
    expect(v.map((x) => x.domain)).not.toContain(d);
    for (const x of v) expect(x.domain.split('.').every((l) => valid.test(l))).toBe(true);
  });

  it('es determinista', () => expect(generateVariants(D)).toEqual(generateVariants(D)));

  it('incluye TLDs alternativos y cada técnica de typo', () => {
    const v = generateVariants(D);
    const doms = v.map((x) => x.domain);
    expect(doms).toEqual(expect.arrayContaining(['premoscorp.com.mx', 'premoscorp.mx', 'premoscorp.net']));
    expect(doms).toContain('premoscrp.com'); // omisión
    expect(doms).toContain('rpemoscorp.com'); // intercambio adyacente
    expect(doms).toContain('prem0scorp.com'); // homóglifo o→0
    const techniques = new Set(v.map((x) => x.technique));
    for (const t of ['tld', 'omission', 'transposition', 'homoglyph']) expect(techniques).toContain(t);
  });

  it('respeta sufijos de dos niveles', () => {
    const doms = generateVariants('empresa.com.mx').map((x) => x.domain);
    expect(doms).toContain('empresa.com');
    expect(doms).toContain('empresa.mx');
    expect(doms).toContain('empres.com.mx');
    expect(doms.some((d) => d.endsWith('.com.com.mx'))).toBe(false);
  });

  it('con un subdominio varía el dominio registrable, que es lo que registra un atacante', () =>
    expect(generateVariants('mail.empresa.com.mx')).toEqual(generateVariants('empresa.com.mx')));

  it('IDN (punycode): solo variantes de TLD', () => {
    const v = generateVariants('xn--espaol-zwa.com');
    expect(v.every((x) => x.technique === 'tld')).toBe(true);
    expect(v.length).toBeGreaterThan(0);
  });

  it('nunca genera etiquetas vacías ni con guion en los extremos', () => {
    for (const x of generateVariants('a-b.com')) expect(x.domain.split('.').every((l) => valid.test(l))).toBe(true);
  });
});

describe('generateVariants con raíces de marca', () => {
  it('con brandRoots [premos] aparecen premos.org y premos.dev, y no desplazan a ninguna variante', () => {
    const v = generateVariants(D, MAX_VARIANTS, { brandRoots: ['premos'] });
    const doms = v.map((x) => x.domain);
    expect(doms).toEqual(expect.arrayContaining(['premos.org', 'premos.dev', 'premos.com', 'premos.mx', 'premos.com.mx']));
    expect(doms).toEqual(expect.arrayContaining(generateVariants(D).map((x) => x.domain)));
    expect(v.find((x) => x.domain === 'premos.org')!.technique).toBe('brand_root');
  });

  it('sin brandRoots el resultado es el de siempre', () => {
    expect(generateVariants(D)).toHaveLength(25);
    expect(generateVariants(D, MAX_VARIANTS, { brandRoots: [] })).toEqual(generateVariants(D));
    expect(generateVariants(D).map((x) => x.domain)).not.toContain('premos.org');
  });

  it('descarta raíces inválidas y no repite el dominio objetivo', () => {
    const doms = generateVariants(D, MAX_VARIANTS, { brandRoots: ['premoscorp', '-malo-', 'con espacio', 'a.b'] }).map((x) => x.domain);
    expect(doms).not.toContain(D);
    expect(new Set(doms).size).toBe(doms.length);
    expect(doms.some((d) => /malo|espacio|a\.b\./.test(d))).toBe(false);
  });

  it('el sensor consulta las raíces de marca que recibe', async () => {
    const dns = fakeDns({ mx: { 'premos.org': [{ exchange: 'mx.malo.net', priority: 10 }] } });
    const scan = await runSensors([createSensorB({ dns, brandRoots: ['premos'] })], D, 'public_passive');
    expect(scan.results[0]).toMatchObject({ status: 'ok', risk: 'high' });
  });
});

describe('analyzeTyposquatting', () => {
  it('sin variantes activas → low y sin hallazgos', async () => {
    const out = await analyzeTyposquatting(D, fakeDns({ a: { [D]: ['198.51.99.1'] } }));
    expect(out.risk).toBe('low');
    expect(out.findings).toEqual([]);
    expect(out.data.activeCount).toBe(0);
    expect(out.data.generated).toBeGreaterThanOrEqual(15);
  });

  it('variante con MX ajeno → high (posible phishing)', async () => {
    const dns = fakeDns({
      a: { [D]: ['198.51.99.1'], 'prem0scorp.com': ['45.10.10.10'] },
      mx: { [D]: [{ exchange: 'mx.premoscorp.com', priority: 10 }], 'prem0scorp.com': [{ exchange: 'mail.malo.net', priority: 10 }] },
    });
    const out = await analyzeTyposquatting(D, dns);
    expect(out.risk).toBe('high');
    expect(out.findings.map((f) => f.code)).toEqual(['b.lookalike.mail_capable']);
    expect(out.findings[0]!.evidence[0]).toContain('prem0scorp.com');
    expect(out.findings[0]!.whyItMattersKey).toBe('mef.why.b.lookalike.mail_capable');
    expect(out.data.mailCapableCount).toBe(1);
    const c = out.data.checked.find((x) => x.domain === 'prem0scorp.com')!;
    expect(c).toMatchObject({ active: true, hasA: true, hasMx: true, sharesInfrastructure: false, technique: 'homoglyph' });
  });

  it('variante que solo resuelve A → medium', async () => {
    const out = await analyzeTyposquatting(D, fakeDns({ a: { 'premoscorp.net': ['45.1.1.1'] } }));
    expect(out.risk).toBe('medium');
    expect(out.findings.map((f) => f.code)).toEqual(['b.lookalike.active']);
  });

  it('variante que comparte IP o MX con el objetivo → mismo titular, low', async () => {
    const dns = fakeDns({
      a: { [D]: ['198.51.99.1'], 'premoscorp.mx': ['198.51.99.1'] },
      mx: {
        [D]: [{ exchange: 'MX.PremosCorp.com.', priority: 10 }],
        'premoscorp.com.mx': [{ exchange: 'mx.premoscorp.com', priority: 5 }],
      },
    });
    const out = await analyzeTyposquatting(D, dns);
    expect(out.risk).toBe('low');
    expect(out.findings.map((f) => f.code)).toEqual(['b.lookalike.same_owner']);
    expect(out.data.sharedInfrastructureCount).toBe(2);
    expect(out.data.mailCapableCount).toBe(0);
  });

  it('MX nulo (RFC 7505) no cuenta como capaz de correo', async () => {
    const out = await analyzeTyposquatting(D, fakeDns({ mx: { 'premoscorp.net': [{ exchange: '', priority: 0 }] } }));
    expect(out.data.mailCapableCount).toBe(0);
    expect(out.data.checked.find((x) => x.domain === 'premoscorp.net')!.active).toBe(false);
  });

  it('consulta A y MX de cada variante', async () => {
    const dns = fakeDns({});
    const out = await analyzeTyposquatting(D, dns);
    for (const v of out.data.checked) {
      expect(dns.queries).toContain(`A ${v.domain}`);
      expect(dns.queries).toContain(`MX ${v.domain}`);
    }
  });

  it('fallos parciales del DNS → hallazgo informativo, sin inventar actividad', async () => {
    const dns = fakeDns({ a: { 'premoscorp.net': dnsError('ETIMEOUT') } });
    const out = await analyzeTyposquatting(D, dns);
    expect(out.data.failedCount).toBe(1);
    expect(out.findings.map((f) => f.code)).toEqual(['b.lookup.partial']);
    expect(out.risk).toBe('low');
  });

  it('si todas las consultas fallan, lanza dns_lookup_failed', async () => {
    const failing = fakeDns({});
    const dns = { ...failing, resolve4: () => Promise.reject(dnsError('ESERVFAIL')), resolveMx: () => Promise.reject(dnsError('ESERVFAIL')) };
    await expect(analyzeTyposquatting(D, dns)).rejects.toThrow('dns_lookup_failed');
  });

  it('no expone IPs en datos ni evidencia', async () => {
    const dns = fakeDns({
      a: { 'prem0scorp.com': ['45.10.10.10'] },
      mx: { 'prem0scorp.com': [{ exchange: 'mail.malo.net', priority: 10 }] },
    });
    expect(JSON.stringify(await analyzeTyposquatting(D, dns))).not.toContain('45.10.10.10');
  });

  it('se integra con el runner', async () => {
    const scan = await runSensors([createSensorB({ dns: fakeDns({ a: { 'premoscorp.net': ['45.1.1.1'] } }) })], D, 'public_passive');
    expect(scan.results[0]).toMatchObject({ sensor: 'B', name: 'typosquatting', status: 'ok', risk: 'medium', light: 'yellow' });
  });
});

describe('DNS lento', () => {
  afterEach(() => vi.useRealTimers());
  const zone = fakeDns({
    a: { [D]: ['198.51.99.1'], 'premoscorp.mx': ['198.51.99.1'] },
    mx: { 'prem0scorp.com': [{ exchange: 'mail.malo.net', priority: 10 }] },
  });
  /** Retrasa las respuestas de los nombres que elija `ms`. */
  const delayed = (ms: (host: string) => number): MefDns => {
    const wait = <T>(host: string, f: () => Promise<T>) => new Promise<void>((r) => setTimeout(r, ms(host))).then(f);
    return {
      resolve4: (h) => wait(h, () => zone.resolve4(h)), resolve6: (h) => wait(h, () => zone.resolve6(h)),
      resolveMx: (h) => wait(h, () => zone.resolveMx(h)), resolveTxt: (h) => wait(h, () => zone.resolveTxt(h)),
    };
  };
  const scan = async (dns: MefDns) => {
    vi.useFakeTimers();
    const p = runSensors([createSensorB({ dns })], D, 'public_passive');
    await vi.advanceTimersByTimeAsync(8_000);
    return p;
  };

  it('conserva lo resuelto cuando una variante no responde y marca la cobertura como parcial', async () => {
    const r = await scan(delayed((h) => (h === 'premoscorp.net' ? 60_000 : 10)));
    expect(r).toMatchObject({ overallRisk: 'high', coverage: 'partial' });
    expect(r.results[0]).toMatchObject({ status: 'ok', data: { failedCount: 1, mailCapableCount: 1, sharedInfrastructureCount: 1 } });
    expect(r.results[0]!.findings.map((f) => f.code)).toContain('b.lookup.partial');
    expect(r.results[0]!.durationMs).toBeLessThan(8_000);
  });

  it('si cada consulta tarda 5 s, termina completo: lo propio y las variantes van a la vez', async () => {
    expect(await scan(delayed(() => 5_000))).toMatchObject({ coverage: 'full', results: [{ status: 'ok' }] });
  });

  it('sin respuesta del dominio propio no acusa a nadie', async () => {
    const r = await scan(delayed((h) => (h === D ? 60_000 : 10)));
    expect(r.results[0]).toMatchObject({ status: 'error', error: 'dns_lookup_failed', findings: [] });
  });

  it('un fallo de DNS que sí respondió no vuelve parcial la cobertura', async () => {
    const dns = fakeDns({ a: { 'premoscorp.net': dnsError('ESERVFAIL') } });
    expect(await runSensors([createSensorB({ dns })], D, 'public_passive')).toMatchObject({ coverage: 'full' });
  });
});
