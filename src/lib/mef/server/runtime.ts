/**
 * Arma la API para el sitio que la aloja. Es la entrada del archivo que genera `npm run build:site`.
 *
 * Variables opcionales de env:
 *  - MEF_DNS_SERVERS: resolvedor propio, separado por comas (para las listas negras).
 *  - MEF_ENABLE_EXTERNAL_BREACHES: "true" enciende XposedOrNot en el Sensor E (requiere aprobación legal, ver README).
 *  - MEF_ENABLE_HUDSON_ROCK: "true" enciende Hudson Rock en el Sensor E (ídem).
 *  - GITHUB_TOKEN: sube el límite de búsquedas del Sensor D.
 */
import { createSystemDns } from '../dns';
import { createSensorA } from '../sensors/sensorA';
import { createSensorB } from '../sensors/sensorB';
import { createSensorC } from '../sensors/sensorC';
import { createSensorD } from '../sensors/sensorD';
import { createSensorE, enabledBreachSources } from '../sensors/sensorE';
import type { SupabaseOptions } from '../supabaseRest';
import { createSupabaseVerificationStore } from '../supabaseStore';
import type { Sensor } from '../types';
import { createHandlers } from './handlers';
import type { MefHandlers } from './handlers';
import { createSupabaseRateLimiter } from './rateLimit';
import type { HashClient } from './rateLimit';
import { createSupabaseScanCache } from './scanCache';

export { createHandlers } from './handlers';

type Env = Record<string, string | undefined>;

export function defaultSensors(env: Env): Sensor[] {
  const dnsServers = (env.MEF_DNS_SERVERS ?? '').split(/[\s,]+/).filter(Boolean);
  const sensors = [
    createSensorA({ dnsServers }), createSensorB({ dnsServers }), createSensorC(), createSensorD({ token: env.GITHUB_TOKEN ?? '' }),
  ] as Sensor[];
  // Apagado no se lista: mostrarlo como "requiere verificación" sería una promesa falsa.
  if (enabledBreachSources(env).length > 0) sensors.push(createSensorE({ env }) as Sensor);
  return sensors;
}

export interface MefHandlersOptions {
  supabase: SupabaseOptions;
  env?: Env;
  /** Función del sitio para seudonimizar IPs. Por defecto, HMAC con la llave de servicio. */
  hashClient?: HashClient;
}

export function createMefHandlers({ supabase, env = process.env, hashClient }: MefHandlersOptions): MefHandlers {
  return createHandlers({
    sensors: defaultSensors(env),
    dns: createSystemDns(),
    verifications: createSupabaseVerificationStore(supabase),
    scans: createSupabaseScanCache(supabase),
    limiter: createSupabaseRateLimiter(supabase, hashClient),
  });
}
