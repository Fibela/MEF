import { describe, expect, it, vi } from 'vitest';
import { runSensors } from '../runner';
import { buildQuery, createSensorD, MEF_USER_AGENT, searchGitHubMentions, type FetchLike } from '../sensors/sensorD';

const D = 'premoscorp.com';
const NOW = Date.parse('2026-12-19T00:00:00Z');

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}

function mockFetch(res: Response | Error) {
  return vi.fn<FetchLike>(async () => {
    if (res instanceof Error) throw res;
    return res;
  });
}

const repo = (pushed: string, fork = false) => ({
  full_name: 'persona/repo-secreto',
  owner: { login: 'persona' },
  html_url: 'https://github.com/persona/repo-secreto',
  description: 'contacto: persona@premoscorp.com',
  pushed_at: pushed,
  fork,
});

describe('searchGitHubMentions', () => {
  it('arma la consulta y cabeceras sin token', async () => {
    const f = mockFetch(json({ total_count: 0, incomplete_results: false, items: [] }));
    await searchGitHubMentions(D, { fetch: f, now: () => NOW });
    const [url, init] = f.mock.calls[0]!;
    const u = new URL(url);
    expect(u.origin + u.pathname).toBe('https://api.github.com/search/repositories');
    expect(u.searchParams.get('q')).toBe(buildQuery(D));
    expect(u.searchParams.get('q')).toBe('"premoscorp.com" in:name,description,readme');
    const h = init.headers as Record<string, string>;
    expect(h['User-Agent']).toBe(MEF_USER_AGENT);
    expect(h.Authorization).toBeUndefined();
    expect(init.redirect).toBe('error');
  });

  it('usa GITHUB_TOKEN si se proporciona', async () => {
    const f = mockFetch(json({ total_count: 0, items: [] }));
    const out = await searchGitHubMentions(D, { fetch: f, token: ' ghp_test ' });
    expect((f.mock.calls[0]![1].headers as Record<string, string>).Authorization).toBe('Bearer ghp_test');
    expect(out.data.authenticated).toBe(true);
  });

  it('sin menciones → low, sin hallazgos', async () => {
    const out = await searchGitHubMentions(D, { fetch: mockFetch(json({ total_count: 0, items: [] })) });
    expect(out.risk).toBe('low');
    expect(out.findings).toEqual([]);
    expect(out.data).toMatchObject({ totalCount: 0, sampled: 0, authenticated: false });
  });

  it('con menciones → medium y métricas agregadas', async () => {
    const items = [repo('2026-12-01T00:00:00Z'), repo('2025-01-01T00:00:00Z', true), repo('2026-11-15T00:00:00Z')];
    const out = await searchGitHubMentions(D, { fetch: mockFetch(json({ total_count: 42, incomplete_results: true, items })), now: () => NOW });
    expect(out.risk).toBe('medium');
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({ code: 'd.repos.mentions', whyItMattersKey: 'mef.why.d.repos.mentions' });
    expect(out.data).toEqual({ totalCount: 42, incomplete: true, sampled: 3, recentlyPushed: 2, forks: 1, authenticated: false });
  });

  it('nunca devuelve nombres de repos, cuentas, URLs ni correos', async () => {
    const out = await searchGitHubMentions(D, { fetch: mockFetch(json({ total_count: 1, items: [repo('2026-12-01T00:00:00Z')] })), now: () => NOW });
    const s = JSON.stringify(out);
    for (const leak of ['persona', 'repo-secreto', 'github.com/', '@']) expect(s).not.toContain(leak);
  });

  it.each([
    [403, { 'x-ratelimit-remaining': '0' }, 'github_rate_limited'],
    [429, {}, 'github_rate_limited'],
    [403, { 'x-ratelimit-remaining': '5' }, 'github_forbidden'],
    [401, {}, 'github_bad_token'],
    [503, {}, 'github_unavailable'],
  ])('HTTP %i → %s', async (status, headers, msg) => {
    const f = mockFetch(json({ message: 'detalle interno' }, status, headers));
    await expect(searchGitHubMentions(D, { fetch: f, token: 'ghp_secreto' })).rejects.toThrow(new Error(msg));
  });

  it('respuesta mal formada → github_bad_response', async () =>
    expect(searchGitHubMentions(D, { fetch: mockFetch(json({ foo: 1 })) })).rejects.toThrow('github_bad_response'));

  it('error de red → github_unreachable (sin filtrar el token)', async () => {
    const p = searchGitHubMentions(D, { fetch: mockFetch(new TypeError('fetch failed ghp_secreto')), token: 'ghp_secreto' });
    await expect(p).rejects.toThrow(new Error('github_unreachable'));
  });

  it('propaga la señal de cancelación del runner', async () => {
    const f = vi.fn<FetchLike>((_url, init) => new Promise((_, reject) => {
      init.signal!.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
    }));
    const scan = await runSensors([createSensorD({ fetch: f, token: '' })], D, 'public_passive', { timeoutMs: 20 });
    expect(scan.results[0]).toMatchObject({ sensor: 'D', status: 'timeout' });
    expect(f.mock.calls[0]![1].signal!.aborted).toBe(true);
  });
});

describe('createSensorD', () => {
  it('lee GITHUB_TOKEN del entorno en cada ejecución', async () => {
    const f = mockFetch(json({ total_count: 0, items: [] }));
    vi.stubEnv('GITHUB_TOKEN', 'ghp_env');
    try {
      const scan = await runSensors([createSensorD({ fetch: f })], D, 'public_passive');
      expect(scan.results[0]).toMatchObject({ sensor: 'D', name: 'github_mentions', status: 'ok', risk: 'low', light: 'green' });
      expect((f.mock.calls[0]![1].headers as Record<string, string>).Authorization).toBe('Bearer ghp_env');
    } finally {
      vi.unstubAllEnvs();
    }
  });
});
