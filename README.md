# MEF — Monitor de Exposición y Filtraciones

Módulo para `premoscorp.com`. Sensores a nivel dominio, costo $0, sin PII ni pasos de remediación.
Todos son pasivos salvo el Sensor C. Los sensores C y E solo corren en dominios verificados por su dueño.

## Estado

- `src/lib/mef/types.ts` — contrato `SensorResult` / `Finding` (qué falla, evidencia, por qué importa).
- `src/lib/mef/validator.ts` — validación FQDN y guardarraíl anti-SSRF (`isBlockedIp`, `assertPublicHost`).
- `src/lib/mef/runner.ts` — orquestador: `Promise.allSettled` + timeout de 8 s por sensor (aborta la señal).
- `src/lib/mef/sensors/sensorA.ts` — Sensor A: MX, SPF, `_dmarc`, DNSBL (`dbl.spamhaus.org`, `multi.surbl.org`, `zen.spamhaus.org`).
- `src/lib/mef/sensors/sensorB.ts` — Sensor B: typosquatting. 15–25 variantes deterministas (TLD alterno, omisión, intercambio,
  homóglifos ASCII) y `resolve4` + `resolve6` + `resolveMx` en paralelo. Solo DNS, sin HTTP ni IPs en la salida.
- `src/lib/mef/sensors/sensorD.ts` — Sensor D: menciones en repos públicos de GitHub (`search/repositories`).
  `GITHUB_TOKEN` opcional. Devuelve solo conteos agregados, nunca nombres de repos ni cuentas.
- `src/lib/mef/verification.ts` — verificación §5 por DNS TXT (`premos-verify=`). `supabaseStore.ts` la guarda en Supabase.
- `src/lib/mef/sensors/sensorC.ts` — Sensor C: archivos sensibles expuestos, con detección de soft-404. Solo `verified_full`.
- `src/lib/mef/sensors/sensorE.ts` — Sensor E: brechas externas (XposedOrNot y Hudson Rock). **Apagado por defecto**;
  exige `MEF_ENABLE_EXTERNAL_BREACHES=true` y `verified_full`. Solo nombres de brechas, años, categorías y conteos.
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

## Fuentes externas de brechas (Sensor E)

Con `MEF_ENABLE_EXTERNAL_BREACHES` ausente o con cualquier valor distinto de `true`, el sensor sale como `skipped` y no
hace ninguna petición. Encenderlo es una decisión legal, no técnica. Lo que dicen las fuentes (revisado el 21 dic 2026):

- **XposedOrNot** ([condiciones](https://xposedornot.com/terms)): la API gratuita es para uso personal, investigación,
  educación y herramientas gratuitas; un servicio a clientes o que genere ingresos necesita un plan comercial. Exige dar
  crédito al mostrar los datos: usar `BREACH_SOURCE_CREDITS`. Límite: 2/s, 50/h y 100/día por IP.
- **Hudson Rock** ([condiciones](https://www.hudsonrock.com/tos)): el endpoint gratuito no pide llave, pero sus condiciones
  no dicen si se permite el uso comercial. Conviene pedir confirmación por escrito.

Si una fuente falla, `data.sources` lo indica y aparece el hallazgo `e.source.incomplete`; si fallan las dos, el sensor
termina en error. Hudson Rock solo se consulta para el dominio principal, no para subdominios. El Sensor E no forma parte
de `mef:smoke` porque el registro de Actions es público.

## Desarrollo

```bash
npm install
npm test         # vitest con DNS y sitios simulados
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
