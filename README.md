# MEF — Monitor de Exposición y Filtraciones

Módulo para `premoscorp.com`. Sensores pasivos a nivel dominio, costo $0, sin PII ni pasos de remediación.

## Estado

- `src/lib/mef/types.ts` — contrato `SensorResult` / `Finding` (qué falla, evidencia, por qué importa).
- `src/lib/mef/validator.ts` — validación FQDN y guardarraíl anti-SSRF (`isBlockedIp`, `assertPublicHost`).
- `src/lib/mef/runner.ts` — orquestador: `Promise.allSettled` + timeout de 8 s por sensor (aborta la señal).
- `src/lib/mef/sensors/sensorA.ts` — Sensor A: MX, SPF, `_dmarc`, DNSBL (`dbl.spamhaus.org`, `multi.surbl.org`, `zen.spamhaus.org`).
- `src/lib/mef/sensors/sensorB.ts` — Sensor B: typosquatting. 15–25 variantes deterministas (TLD alterno, omisión, intercambio,
  homóglifos ASCII) y `resolve4` + `resolveMx` en paralelo. Solo DNS, sin HTTP ni IPs en la salida.
- `src/lib/mef/sensors/sensorD.ts` — Sensor D: menciones en repos públicos de GitHub (`search/repositories`).
  `GITHUB_TOKEN` opcional. Devuelve solo conteos agregados, nunca nombres de repos ni cuentas.

## Desarrollo

```bash
npm install
npm test         # vitest con DNS simulado
npm run typecheck
```

### Nota sobre DNSBL

Spamhaus y SURBL rechazan consultas que llegan desde resolvedores públicos (Google, Cloudflare, etc.) y responden
con códigos especiales. El Sensor A los trata como `indeterminado`, nunca como `listado`. En producción conviene
pasar `dnsServers` a `createSensorA` apuntando a un resolvedor propio, o usar la Data Query Service gratuita de Spamhaus.
