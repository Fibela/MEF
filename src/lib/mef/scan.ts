import type { MefDns } from './dns';
import { runSensors } from './runner';
import type { RunOptions, ScanResult } from './runner';
import type { Sensor } from './types';
import { normalizeDomain } from './validator';
import { authorizeVerifiedScan } from './verification';
import type { DenialReason, VerificationStore } from './verification';

export interface MefScanRequest {
  domain: string;
  /** Llave de acceso del solicitante. Sin ella, el escaneo es siempre público. */
  accessKey?: string;
  dns: Pick<MefDns, 'resolveTxt'>;
  store: VerificationStore;
  sensors: Sensor[];
  options?: RunOptions;
}

export type MefScanResult = ScanResult & { verification: 'verified' | 'not_requested' | DenialReason };

/**
 * Punto de entrada para la API: el modo lo decide el servidor, nunca el cliente.
 * Si la autorización falla, el escaneo sigue en modo público e indica el motivo.
 * Devuelve null si el dominio no es válido.
 */
export async function runMefScan(req: MefScanRequest): Promise<MefScanResult | null> {
  const domain = normalizeDomain(req.domain);
  if (!domain) return null;

  let verification: MefScanResult['verification'] = 'not_requested';
  if (req.accessKey) {
    const auth = await authorizeVerifiedScan({ domain, accessKey: req.accessKey, dns: req.dns, store: req.store });
    verification = auth.authorized ? 'verified' : auth.reason;
  }
  const mode = verification === 'verified' ? 'verified_full' : 'public_passive';
  return { ...(await runSensors(req.sensors, domain, mode, req.options)), verification };
}
