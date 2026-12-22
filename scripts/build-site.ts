/**
 * Genera el motor del MEF como un solo archivo ESM sin dependencias, para copiarlo al sitio:
 *   npm run build:site -- ../mi-sitio/server/mef/engine.js
 * Sin minificar, para que el cambio se pueda revisar en el PR del sitio.
 */
import { execFileSync } from 'node:child_process';
import { build } from 'esbuild';

const outfile = process.argv[2] ?? 'dist/mef-engine.js';
const git = (...args: string[]) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const version = git('rev-parse', '--short=12', 'HEAD') + (git('status', '--porcelain', '--', 'src') ? ' + cambios sin confirmar' : '');

await build({
  entryPoints: ['src/lib/mef/server/runtime.ts'],
  outfile, bundle: true, platform: 'node', target: 'node20', format: 'esm', charset: 'utf8',
  banner: { js: `// GENERADO desde Fibela/MEF @ ${version} con "npm run build:site". No editar a mano.` },
});
console.log(`${outfile} (${version})`);
