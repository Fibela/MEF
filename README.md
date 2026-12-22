# MEF — Monitor de Exposición y Filtraciones

Módulo para `premoscorp.com`. Sensores pasivos a nivel dominio, costo $0, sin PII ni pasos de remediación.

## Estado

- `src/lib/mef/types.ts` — contrato `SensorResult` / `Finding` (qué falla, evidencia, por qué importa).
- `src/lib/mef/validator.ts` — validación FQDN y guardarraíl anti-SSRF (`isBlockedIp`, `assertPublicHost`).
- `src/lib/mef/runner.ts` — orquestador: `Promise.allSettled` + timeout de 8 s por sensor (aborta la señal).
- `src/lib/mef/sensors/sensorA.ts` — Sensor A: MX, SPF, `_dmarc`, DNSBL (`dbl.spamhaus.org`, `multi.surbl.org`, `zen.spamhaus.org`).
- `src/lib/mef/sensors/sensorB.ts` — Sensor B: typosquatting. 15–25 variantes deterministas (TLD alterno, omisión, intercambio,
  homóglifos ASCII) y `resolve4` + `resolve6` + `resolveMx` en paralelo. Solo DNS, sin HTTP ni IPs en la salida.
- `src/lib/mef/sensors/sensorD.ts` — Sensor D: menciones en repos públicos de GitHub (`search/repositories`).
  `GITHUB_TOKEN` opcional. Devuelve solo conteos agregados, nunca nombres de repos ni cuentas.

## Desarrollo

```bash
npm install
npm test         # vitest con DNS simulado
npm run typecheck
npm run mef:smoke   # sensores A, B y D con DNS y GitHub reales (acepta dominios como argumentos)
```

La prueba en vivo también corre en GitHub Actions (`MEF smoke`): a mano desde la pestaña Actions y en cada PR que
toque el MEF. Su registro es público, así que solo imprime estados, conteos y códigos de hallazgo.

### Resultado del escaneo

- `overallRisk` es `null` si ningún sensor terminó: no se revisó nada y no debe mostrarse en verde ni guardarse en caché.
- `coverage` (`full` / `partial` / `none`) dice si algún sensor falló. Con `partial`, el riesgo solo cubre lo revisado.

### Entorno

El módulo usa `node:dns` y `node:net`: en Vercel necesita el runtime de Node (`export const runtime = 'nodejs'`), no Edge.
No tiene dependencias en producción.

### Nota sobre DNSBL

Spamhaus y SURBL rechazan consultas que llegan desde resolvedores públicos (Google, Cloudflare, etc.) y responden
con códigos especiales. El Sensor A los trata como `indeterminado`, nunca como `listado`. Otros (8.8.8.8 con Spamhaus)
responden NXDOMAIN a todo; por eso cada escaneo consulta también el punto de prueba de cada lista y, si no aparece como
listado, su "no listado" pasa a `indeterminado`. En producción conviene
pasar `dnsServers` a `createSensorA` apuntando a un resolvedor propio, o usar la Data Query Service gratuita de Spamhaus.
