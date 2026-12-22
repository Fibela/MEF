import { describe, expect, it } from 'vitest';
import { runSensors } from '../runner';
import {
  analyzeDomainMail, classifySpoofing, createSensorA, interpretDnsblAnswer, parseDmarc, parseSpf,
} from '../sensors/sensorA';
import { dnsError, fakeDns, type FakeZone } from './fakeDns';

const D = 'empresa.com.mx';
const MX = [{ exchange: 'mx1.empresa.com.mx', priority: 10 }];

function zone(spf: string | null, dmarc: string | null, extra: FakeZone = {}): FakeZone {
  return {
    mx: { [D]: MX, ...extra.mx },
    txt: {
      ...(spf ? { [D]: [[spf], ['google-site-verification=abc']] } : {}),
      ...(dmarc ? { [`_dmarc.${D}`]: [[dmarc]] } : {}),
      ...extra.txt,
    },
    a: { 'mx1.empresa.com.mx': ['203.0.114.10'], ...extra.a },
  };
}

describe('parseSpf', () => {
  it.each([
    ['v=spf1 include:_spf.google.com -all', 'strict'],
    ['v=spf1 mx ~all', 'softfail'],
    ['v=spf1 mx ?all', 'neutral'],
    ['v=spf1 mx', 'neutral'],
    ['v=spf1 +all', 'permissive'],
    ['v=spf1 all', 'permissive'],
    ['v=spf1 redirect=_spf.proveedor.com', 'delegated'],
  ])('%s → %s', (rec, strength) => expect(parseSpf([rec]).strength).toBe(strength));

  it('une registros TXT partidos en varias cadenas', async () => {
    const dns = fakeDns(zone(null, null, { txt: { [D]: [['v=spf1 include:a.com ', '-all']] } }));
    expect((await analyzeDomainMail(D, dns)).data.spf.strength).toBe('strict');
  });
  it('varios registros SPF = inválido', () => expect(parseSpf(['v=spf1 -all', 'v=spf1 ~all']).strength).toBe('invalid'));
  it('ignora TXT que no son SPF', () => expect(parseSpf(['v=spf10 x', 'hola']).present).toBe(false));
  it('cuenta mecanismos con consulta DNS', () =>
    expect(parseSpf(['v=spf1 include:a include:b a mx ptr exists:x ip4:1.2.3.4 -all']).lookupMechanisms).toBe(6));
});

describe('parseDmarc', () => {
  it('lee política, sp y pct sin exponer direcciones', () => {
    const d = parseDmarc(['v=DMARC1; p=reject; sp=none; pct=50; rua=mailto:persona@empresa.com.mx']);
    expect(d).toEqual({ present: true, recordCount: 1, policy: 'reject', subdomainPolicy: 'none', pct: 50, hasAggregateReports: true });
    expect(JSON.stringify(d)).not.toContain('@');
  });
  it('sp hereda de p', () => expect(parseDmarc(['v=DMARC1; p=quarantine']).subdomainPolicy).toBe('quarantine'));
  it('dos registros = sin política', () => expect(parseDmarc(['v=DMARC1; p=reject', 'v=DMARC1; p=none']).present).toBe(false));
  it('p inválida = sin política', () => expect(parseDmarc(['v=DMARC1; p=bloquear']).present).toBe(false));
});

describe('classifySpoofing', () => {
  const spf = (r: string) => parseSpf([r]);
  const dm = (r: string | null) => parseDmarc(r ? [r] : []);
  it.each([
    ['v=spf1 -all', 'v=DMARC1; p=reject', 'protegido'],
    ['v=spf1 ~all', 'v=DMARC1; p=quarantine', 'protegido'],
    ['v=spf1 -all', 'v=DMARC1; p=reject; pct=20', 'parcial'],
    ['v=spf1 -all', 'v=DMARC1; p=none', 'parcial'],
    ['v=spf1 +all', 'v=DMARC1; p=reject', 'parcial'],
    ['v=spf1 ?all', 'v=DMARC1; p=none', 'suplantable'],
    ['v=spf1 -all', null, 'suplantable'],
  ])('SPF %s + DMARC %s → %s', (s, d, out) => expect(classifySpoofing(spf(s), dm(d))).toBe(out));
});

describe('interpretDnsblAnswer', () => {
  it('127.0.0.2 en zen = listado', () => expect(interpretDnsblAnswer('zen.spamhaus.org', ['127.0.0.2'])).toBe(true));
  it('códigos de error de Spamhaus = indeterminado', () => {
    expect(interpretDnsblAnswer('zen.spamhaus.org', ['127.255.255.254'])).toBeNull();
    expect(interpretDnsblAnswer('dbl.spamhaus.org', ['127.0.1.255'])).toBeNull();
  });
  it('SURBL 127.0.0.1 (acceso bloqueado) = indeterminado', () =>
    expect(interpretDnsblAnswer('multi.surbl.org', ['127.0.0.1'])).toBeNull());
  it('respuesta fuera de 127/8 (NXDOMAIN secuestrado) = indeterminado', () =>
    expect(interpretDnsblAnswer('dbl.spamhaus.org', ['92.242.132.24'])).toBeNull());
});

describe('Sensor A completo', () => {
  it('dominio bien configurado y limpio → protegido / limpio / low', async () => {
    const dns = fakeDns(zone('v=spf1 include:_spf.google.com -all', 'v=DMARC1; p=reject; rua=mailto:dmarc@empresa.com.mx'));
    const out = await analyzeDomainMail(D, dns);
    expect(out.data.spoofing).toBe('protegido');
    expect(out.data.blacklist.status).toBe('limpio');
    expect(out.risk).toBe('low');
    expect(out.findings).toEqual([]);
    expect(dns.queries).toContain('A 10.114.0.203.zen.spamhaus.org');
    expect(dns.queries).toContain(`A ${D}.dbl.spamhaus.org`);
    expect(dns.queries).toContain(`A ${D}.multi.surbl.org`);
  });

  it('sin DMARC ni SPF → suplantable, riesgo alto', async () => {
    const out = await analyzeDomainMail(D, fakeDns(zone(null, null)));
    expect(out.data.spoofing).toBe('suplantable');
    expect(out.risk).toBe('high');
    expect(out.findings.map((f) => f.code)).toEqual(expect.arrayContaining(['a.dmarc.missing', 'a.spf.missing']));
  });

  it('+all → crítico', async () => {
    const out = await analyzeDomainMail(D, fakeDns(zone('v=spf1 +all', 'v=DMARC1; p=none')));
    expect(out.risk).toBe('critical');
  });

  it('IP de MX listada en zen → listado', async () => {
    const dns = fakeDns(zone('v=spf1 -all', 'v=DMARC1; p=reject', { a: { '10.114.0.203.zen.spamhaus.org': ['127.0.0.4'] } }));
    const out = await analyzeDomainMail(D, dns);
    expect(out.data.blacklist.status).toBe('listado');
    expect(out.findings.find((f) => f.code === 'a.blacklist.listed')?.evidence).toEqual(['203.0.114.10 en zen.spamhaus.org']);
    expect(out.risk).toBe('high');
  });

  it('dominio listado en DBL → listado', async () => {
    const dns = fakeDns(zone('v=spf1 -all', 'v=DMARC1; p=reject', { a: { [`${D}.dbl.spamhaus.org`]: ['127.0.1.2'] } }));
    expect((await analyzeDomainMail(D, dns)).data.blacklist.status).toBe('listado');
  });

  it('DNSBL bloqueada por resolvedor público → indeterminado, nunca "listado"', async () => {
    const dns = fakeDns(zone('v=spf1 -all', 'v=DMARC1; p=reject', {
      a: { '10.114.0.203.zen.spamhaus.org': ['127.255.255.254'], [`${D}.dbl.spamhaus.org`]: dnsError('ETIMEOUT') },
    }));
    const out = await analyzeDomainMail(D, dns);
    expect(out.data.blacklist.status).toBe('indeterminado');
    expect(out.findings.map((f) => f.code)).toContain('a.blacklist.indeterminate');
  });

  it('no consulta DNSBL para IPs privadas de MX', async () => {
    const dns = fakeDns(zone('v=spf1 -all', 'v=DMARC1; p=reject', { a: { 'mx1.empresa.com.mx': ['10.0.0.5'] } }));
    await analyzeDomainMail(D, dns);
    expect(dns.queries.some((q) => q.includes('zen.spamhaus.org'))).toBe(false);
  });

  it('MX nulo se reporta como informativo', async () => {
    const dns = fakeDns(zone('v=spf1 -all', 'v=DMARC1; p=reject', { mx: { [D]: [{ exchange: '', priority: 0 }] } }));
    const out = await analyzeDomainMail(D, dns);
    expect(out.data.mx.nullMx).toBe(true);
    expect(out.findings.map((f) => f.code)).toContain('a.mx.null');
  });

  it('falla de DNS (SERVFAIL) en TXT → error, no conclusiones falsas', async () => {
    const dns = fakeDns({ txt: { [D]: dnsError('ESERVFAIL') } });
    await expect(analyzeDomainMail(D, dns)).rejects.toThrow('dns_lookup_failed');
  });

  it('dominio inexistente (NXDOMAIN) → error, no "suplantable"', async () => {
    await expect(analyzeDomainMail(D, fakeDns({}))).rejects.toThrow('domain_not_found');
  });

  it('salida sin direcciones de correo ni campos de remediación', async () => {
    const out = await analyzeDomainMail(D, fakeDns(zone('v=spf1 ~all', 'v=DMARC1; p=none; rua=mailto:a@b.mx; ruf=mailto:c@d.mx')));
    const json = JSON.stringify(out);
    expect(json).not.toMatch(/@/);
    expect(json).not.toMatch(/remedia|fix|solution|steps/i);
    for (const f of out.findings) expect(f.whyItMattersKey).toMatch(/^mef\.why\.a\./);
  });

  it('se integra con el runner', async () => {
    const sensor = createSensorA({ dns: fakeDns(zone('v=spf1 -all', 'v=DMARC1; p=reject')) });
    const r = await runSensors([sensor], D, 'public_passive');
    expect(r.results[0]).toMatchObject({ sensor: 'A', status: 'ok', risk: 'low', light: 'green' });
  });
});
