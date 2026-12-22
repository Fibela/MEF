/**
 * Verificación §5: demuestra control de un dominio mediante un registro DNS TXT.
 *
 * El TXT es público, así que por sí solo no prueba quién pide el escaneo. Por eso el solicitante
 * recibe una llave de acceso aleatoria y en el DNS solo se publica su hash:
 *   premos-verify=sha256("mef-verify:v1:" + dominio + ":" + llave)
 * Sin la llave, nadie puede pedir el modo verificado de un dominio ajeno ya verificado.
 *
 * La llave nunca se guarda ni se registra. La tabla solo recibe dominio, hash y fechas, y solo cuando
 * el TXT ya coincide: un tercero no puede crear ni sobrescribir filas de un dominio que no controla.
 * La verificación vale para el nombre exacto; no se hereda a subdominios.
 */
import { createHash, randomBytes } from 'node:crypto';
import { isNoData } from './dns';
import type { MefDns } from './dns';
import { normalizeDomain } from './validator';

export const TXT_PREFIX = 'premos-verify=';
export const VERIFICATION_TTL_MS = 90 * 86_400_000;

const ACCESS_KEY = /^[A-Za-z0-9_-]{43}$/;

/** Fila de mef_domain_verifications. Sin PII. */
export interface DomainVerification {
  domain: string;
  txtToken: string;
  verifiedAt: Date;
  expiresAt: Date;
}

export interface VerificationStore {
  get(domain: string): Promise<DomainVerification | null>;
  /** Inserta o reemplaza la fila del dominio. */
  save(row: DomainVerification): Promise<void>;
}

export interface VerificationChallenge {
  /** Nombre donde se publica el TXT (el propio dominio). */
  txtName: string;
  txtValue: string;
  /** Secreto del solicitante: mostrar una sola vez, nunca persistir en el servidor. */
  accessKey: string;
}

export type VerificationFailure = 'invalid_request' | 'txt_not_found' | 'dns_error' | 'store_error';
export type ConfirmResult = { status: 'verified'; expiresAt: Date } | { status: VerificationFailure };
export type DenialReason = VerificationFailure | 'not_verified' | 'expired';
export type AuthorizationResult = { authorized: true } | { authorized: false; reason: DenialReason };

export interface VerificationRequest {
  domain: string;
  accessKey: string;
  dns: Pick<MefDns, 'resolveTxt'>;
  store: VerificationStore;
  now?: () => number;
}

export function deriveTxtToken(domain: string, accessKey: string): string {
  return createHash('sha256').update(`mef-verify:v1:${domain}:${accessKey}`).digest('hex');
}

/** Genera el reto. No escribe en base de datos. Devuelve null si el dominio no es válido. */
export function createChallenge(input: unknown): VerificationChallenge | null {
  const domain = normalizeDomain(input);
  if (!domain) return null;
  const accessKey = randomBytes(32).toString('base64url');
  return { txtName: domain, txtValue: TXT_PREFIX + deriveTxtToken(domain, accessKey), accessKey };
}

function parseRequest(req: VerificationRequest): { domain: string; token: string } | null {
  const domain = normalizeDomain(req.domain);
  if (!domain || !ACCESS_KEY.test(req.accessKey)) return null;
  return { domain, token: deriveTxtToken(domain, req.accessKey) };
}

async function checkTxt(dns: VerificationRequest['dns'], domain: string, token: string): Promise<'found' | 'txt_not_found' | 'dns_error'> {
  try {
    const records = await dns.resolveTxt(domain);
    return records.some((chunks) => chunks.join('').trim() === TXT_PREFIX + token) ? 'found' : 'txt_not_found';
  } catch (err) {
    return isNoData(err) ? 'txt_not_found' : 'dns_error';
  }
}

/** Comprueba el TXT y, solo si coincide, registra la verificación. */
export async function confirmDomainVerification(req: VerificationRequest): Promise<ConfirmResult> {
  const parsed = parseRequest(req);
  if (!parsed) return { status: 'invalid_request' };
  const txt = await checkTxt(req.dns, parsed.domain, parsed.token);
  if (txt !== 'found') return { status: txt };

  const now = (req.now ?? Date.now)();
  const expiresAt = new Date(now + VERIFICATION_TTL_MS);
  try {
    await req.store.save({ domain: parsed.domain, txtToken: parsed.token, verifiedAt: new Date(now), expiresAt });
  } catch {
    return { status: 'store_error' };
  }
  return { status: 'verified', expiresAt };
}

/**
 * Decide si este solicitante puede usar verified_full ahora mismo. Ante cualquier duda, no autoriza.
 * El TXT se vuelve a consultar en cada escaneo: retirarlo revoca el permiso de inmediato.
 */
export async function authorizeVerifiedScan(req: VerificationRequest): Promise<AuthorizationResult> {
  const parsed = parseRequest(req);
  if (!parsed) return { authorized: false, reason: 'invalid_request' };

  let row: DomainVerification | null;
  try {
    row = await req.store.get(parsed.domain);
  } catch {
    return { authorized: false, reason: 'store_error' };
  }
  if (!row || row.txtToken !== parsed.token) return { authorized: false, reason: 'not_verified' };
  // Negado a propósito: una fecha inválida (NaN) también cuenta como caducada.
  if (!(row.expiresAt.getTime() > (req.now ?? Date.now)())) return { authorized: false, reason: 'expired' };

  const txt = await checkTxt(req.dns, parsed.domain, parsed.token);
  return txt === 'found' ? { authorized: true } : { authorized: false, reason: txt };
}
