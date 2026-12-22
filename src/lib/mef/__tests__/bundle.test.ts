/**
 * Compatibilidad con funciones serverless de Node (Vercel): el módulo debe empaquetarse sin
 * dependencias externas ni binarios nativos, y funcionar ya empaquetado en CJS y ESM.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { isBuiltin } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build } from 'esbuild';
import { afterAll, describe, expect, it } from 'vitest';

const out = mkdtempSync(join(tmpdir(), 'mef-bundle-'));
afterAll(() => rmSync(out, { recursive: true, force: true }));

const DRIVER = `
  const nx = () => Promise.reject(Object.assign(new Error('x'), { code: 'ENODATA' }));
  const dns = { resolveMx: nx, resolveTxt: nx, resolve4: nx, resolve6: nx };
  const fetch = async () => new Response(JSON.stringify({ total_count: 0, items: [] }));
  const sensors = [m.createSensorA({ dns }), m.createSensorB({ dns }), m.createSensorD({ fetch, token: '' })];
  m.runSensors(sensors, 'premoscorp.com', 'public_passive').then((r) => console.log(r.results.map((x) => x.status).join()));
`;

describe.each([
  ['cjs', (f: string) => ['-e', `const m = require(${JSON.stringify(f)});${DRIVER}`]],
  ['esm', (f: string) => ['--input-type=module', '-e', `import * as m from ${JSON.stringify(f)};${DRIVER}`]],
] as const)('bundle %s', (format, args) => {
  it('solo usa módulos integrados de Node y se ejecuta sin complementos nativos', async () => {
    const file = join(out, `mef.${format === 'cjs' ? 'cjs' : 'mjs'}`);
    const res = await build({
      entryPoints: ['src/lib/mef/index.ts'], outfile: file, bundle: true, platform: 'node', target: 'node20', format, metafile: true, logLevel: 'silent',
    });
    const imports = Object.values(res.metafile.outputs).flatMap((o) => o.imports.map((i) => i.path));
    expect(imports.filter((i) => !isBuiltin(i))).toEqual([]);
    expect(Object.keys(res.metafile.inputs).filter((i) => !i.startsWith('src/lib/mef/'))).toEqual([]);
    expect(execFileSync(process.execPath, ['--no-addons', ...args(file)], { encoding: 'utf8' }).trim()).toBe('ok,ok,ok');
  });
});
