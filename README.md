# MEF — Monitor de Exposición y Filtraciones

Módulo para `premoscorp.com`. Sensores a nivel dominio, costo $0, sin PII ni pasos de remediación.
Todos son pasivos salvo el Sensor C, que solo corre en dominios verificados por su dueño.

## Estado

- `src/lib/mef/types.ts` — contrato `SensorResult` / `Finding` (qué falla, evidencia, por qué importa).
- `src/lib/mef/validator.ts` — validación FQDN y guardarraíl anti-SSRF (`isBlockedIp`, `assertPublicHost`).
- `src/lib/mef/runner.ts` — orquestador: `Promise.allSettled` + timeout de 8 s por sensor (aborta la señal).
- `src/lib/mef/sensors/sensorA.ts` — Sensor A: MX, SPF, `_dmarc`, DNSBL (`dbl.spamhaus.org`, `multi.surbl.org`, `zen.spamhaus.org`).
- `src/lib/mef/sensors/sensorB.ts` — Sensor B: typosquatting. 15–25 variantes deterministas (TLD alterno, omisión, intercambio,
  homóglifos ASCII) y `resolve4` + `resolveMx` en paralelo. Solo DNS, sin HTTP ni IPs en la salida.
- `src/lib/mef/sensors/sensorD.ts` — Sensor D: menciones en repos públicos de GitHub (`search/repositories`).
  `GITHUB_TOKEN` opcional. Devuelve solo conteos agregados, nunca nombres de repos ni cuentas.
- `src/lib/mef/verification.ts` — verificación §5 por DNS TXT (`premos-verify=`). `supabaseStore.ts` la guarda en Supabase.
- `src/lib/mef/sensors/sensorC.ts` — Sensor C: archivos sensibles expuestos, con detección de soft-404. Solo `verified_full`.
- `src/lib/mef/scan.ts` — `runMefScan`: punto de entrada para la API. Decide el modo en el servidor.
- `supabase/migrations/` — tabla `mef_domain_verifications` (RLS activo, sin acceso público).

## Verificación de dominio

1. `createChallenge(dominio)` devuelve el valor TXT y una **llave de acceso** que se muestra una sola vez y no se guarda.
2. El dueño publica `premos-verify=<hash>` como TXT en el propio dominio.
3. `confirmDomainVerification` comprueba el TXT y registra la verificación por 90 días.
4. `runMefScan` con la llave corre en `verified_full`; sin ella, o si algo falla, corre en `public_passive`.

El TXT es público, así que no basta para saber quién pide el escaneo: la llave evita que un tercero vea los
archivos expuestos de un dominio ajeno ya verificado. El TXT se consulta en cada escaneo; retirarlo revoca el permiso.
La API debe usar siempre `runMefScan`: `runSensors` no comprueba la autorización.

## Desarrollo

```bash
npm install
npm test         # vitest con DNS y sitios simulados
npm run typecheck
```

### Nota sobre DNSBL

Spamhaus y SURBL rechazan consultas que llegan desde resolvedores públicos (Google, Cloudflare, etc.) y responden
con códigos especiales. El Sensor A los trata como `indeterminado`, nunca como `listado`. En producción conviene
pasar `dnsServers` a `createSensorA` apuntando a un resolvedor propio, o usar la Data Query Service gratuita de Spamhaus.
