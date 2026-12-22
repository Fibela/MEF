/** Sufijos de dos niveles más comunes; sin depender de la Public Suffix List completa. */
const TWO_LEVEL_SUFFIXES = new Set([
  'com.mx', 'org.mx', 'net.mx', 'edu.mx', 'gob.mx',
  'co.uk', 'org.uk', 'com.br', 'com.ar', 'com.co', 'com.pe', 'com.es', 'co.jp', 'com.au',
]);

/** Separa "empresa.com.mx" en { label: "empresa", suffix: "com.mx", prefix: "" }. */
export function splitDomain(domain: string): { prefix: string; label: string; suffix: string } {
  const parts = domain.split('.');
  const last2 = parts.slice(-2).join('.');
  const suffixLen = parts.length >= 3 && TWO_LEVEL_SUFFIXES.has(last2) ? 2 : 1;
  const suffix = parts.slice(-suffixLen).join('.');
  const label = parts[parts.length - suffixLen - 1] ?? '';
  const prefix = parts.slice(0, parts.length - suffixLen - 1).join('.');
  return { prefix, label, suffix };
}

/** Dominio registrable: "mail.empresa.com.mx" → "empresa.com.mx". */
export function registrableDomain(domain: string): string {
  const { label, suffix } = splitDomain(domain);
  return `${label}.${suffix}`;
}

/** Quita "www.": su correo y su reputación son los del dominio principal ("www.empresa.com" → "empresa.com"). */
export function stripWww(domain: string): string {
  return /^www(\.|$)/.test(splitDomain(domain).prefix) ? domain.slice(4) : domain;
}
