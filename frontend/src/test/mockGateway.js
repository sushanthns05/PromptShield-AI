import { vi } from 'vitest';
import fixtures from './fixtures.json';

export { fixtures };

export const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

const DEFAULT_ROUTES = {
  'GET /health': fixtures.health,
  'GET /api/v1/auth/whoami': fixtures.whoami,
  'GET /api/v1/dashboard/overview': fixtures.overview,
  'GET /api/v1/dashboard/events': fixtures.events,
  'GET /api/v1/dashboard/events/export': () =>
    new Response(fixtures.eventsCsv, { headers: { 'content-type': 'text/csv; charset=utf-8' } }),
  'GET /api/v1/security/policies': fixtures.policies,
  'GET /api/v1/dashboard/approvals': fixtures.approvals,
  'GET /api/v1/tools/registry': fixtures.tools,
  'GET /api/v1/benchmarks': fixtures.benchmarks,
  'POST /api/v1/analyze': fixtures.analyzeAllow,
  'POST /api/v1/scan-document': fixtures.scan,
  'POST /api/v1/scan-output': fixtures.outputSanitize,
  'POST /api/v1/tools/authorize': fixtures.authorize,
  'POST /api/v1/tools/execute': fixtures.execute,
};

/**
 * Replaces fetch with canned responses captured from the real backend. Overrides may be a body
 * or a function of the call. Unknown routes return 404, as the real gateway does.
 * Returns the list of calls made.
 */
export function mockGateway(overrides = {}) {
  const routes = { ...DEFAULT_ROUTES, ...overrides };
  const calls = [];
  vi.stubGlobal('fetch', async (url, options = {}) => {
    const { origin, pathname, searchParams } = new URL(url);
    const call = {
      origin,
      path: pathname,
      method: options.method,
      query: Object.fromEntries(searchParams),
      headers: options.headers,
      body: options.body ? JSON.parse(options.body) : undefined,
    };
    calls.push(call);
    const route = routes[`${call.method} ${pathname}`];
    if (route === undefined) return json({ detail: 'Not Found' }, 404);
    return typeof route === 'function' ? route(call) : json(route);
  });
  return calls;
}
