// Capacity scenario: one edge at a fixed rate with traffic shaped
// like a public API, checked against a p99 budget. loadtest/scenario.sh runs
// it once per step and adds CPU and Valkey figures. PUBLISH=1 installs the
// scenario policy first; SENSORS=N adds N log-only rules shaped like the
// autopilot's sensors, to measure what each costs. BODY=1 sends the /login
// requests (5% of the load) as JSON POSTs of about 200 bytes. With PUBLISH=1, BODY_RULE=1 also
// publishes an access rule that reads the body on /login, so the edge buffers
// and parses every login body; the load's role never matches, so nothing is
// blocked. Two runs (BODY_RULE=0 and 1) give the cost of body matching.
// BIG_HEADER=N adds a header of N bytes to every GET, for capture.js.
//
// Mix: 50% /api/ (site-wide + api rule), 45% pages (site-wide only),
// 5% /login (site-wide + login rule): 1.55 rate-limit rules per request.
// Limits are far above any one client's share, so nothing is limited and
// every matched rule costs a Valkey call.
import http from 'k6/http';
import { check } from 'k6';
import { session, publish, converged } from './admin.js';
import { path, rule, viewer } from './lib.js';

const rate = Number(__ENV.RATE || 500);
const budget = Number(__ENV.BUDGET_MS || 10);
const ips = Number(__ENV.IPS || 100000);
const seconds = parseInt(__ENV.DURATION || '30s', 10);
const paths = ['/api/items', '/pages/home', '/login'];

export const options = {
  setupTimeout: '120s',
  summaryTrendStats: ['med', 'p(95)', 'p(99)', 'max'],
  scenarios: {
    load: { executor: 'constant-arrival-rate', exec: 'hit', rate, timeUnit: '1s', duration: __ENV.DURATION || '30s', preAllocatedVUs: 100, maxVUs: 2000 },
  },
  thresholds: {
    'http_req_duration{scenario:load}': [`p(99)<${budget}`],
    'http_req_failed{scenario:load}': ['rate<0.001'],
    // Under 1% of the run's iterations may start late (the load generator
    // shares the machine).
    'dropped_iterations{scenario:load}': [`count<${Math.ceil(rate * seconds * 0.01)}`],
    'http_reqs{scenario:load}': ['count>=0'],
    // Keeps the login sub-metric in the summary.
    'http_req_duration{name:login}': ['p(99)>=0'],
  },
};

const body = __ENV.BODY === '1';
const big = __ENV.BIG_HEADER > 0 ? { 'x-big': 'a'.repeat(Number(__ENV.BIG_HEADER)) } : {};
const loginBody = (n) => JSON.stringify({ email: `user${n}@example.com`, password: 'k6-fixed-password-0123456789abcd', role: 'member', remember: true, note: 'x'.repeat(60) });
const bodyRule = {
  id: 'login-body',
  expression: {
    combinator: 'and',
    rules: [
      { field: 'http.request.uri.path', operator: 'eq', value: '/login' },
      {
        combinator: 'or',
        rules: [
          { field: 'http.request.body.json', key: 'role', operator: 'in', value: ['admin', 'staff'] },
          { field: 'http.request.body.state', operator: 'in', value: ['oversize', 'unparsed', 'unsupported_encoding', 'unsupported_charset'] },
        ],
      },
    ],
  },
  settings: { block: 'block' },
};

// The sensor-<i> rules alternate an in-memory 404 count and a distinct-paths
// count, both per IP, over the three paths. A person can't use the
// autopilot's ap- prefix; the edge runs both the same. With 10 sensors a
// path has at most 2 count rules and every request stays within the edge's
// per-request rule limits.
const sensors = Array.from({ length: Number(__ENV.SENSORS || 0) }, (_, i) =>
  rule(`sensor-${i}`, path('eq', paths[i % 3]), {
    action: 'log',
    period: '1m',
    ...(i % 2 === 0 ? { algorithm: 'sliding_window', limit: 1000, count_statuses: ['404'] } : { algorithm: 'distinct', distinct_of: 'path', limit: 1000 }),
  }),
);

export function setup() {
  if (__ENV.PUBLISH !== '1') return;
  const cookie = session();
  const v = publish(cookie, (c) => ({
    ...c,
    ...(__ENV.BODY_RULE === '1' ? { config_rules: [...(c.config_rules ?? []), bodyRule] } : {}),
    rate_limit_rules: [
      rule('all-per-ip', { combinator: 'and', rules: [] }, { algorithm: 'sliding_window', limit: 6000, period: '1m' }),
      rule('api-per-ip', path('starts_with', '/api/'), { algorithm: 'token_bucket', limit: 100, period: '1s', burst: 200 }),
      rule('login', path('eq', '/login'), { algorithm: 'sliding_window', limit: 100, period: '1m' }),
      ...sensors,
    ],
  }), { message: 'capacity scenario', tests: [] });
  converged(cookie, v);
}

export function hit() {
  const r = Math.random();
  const p = r < 0.5 ? paths[0] : r < 0.95 ? paths[1] : paths[2];
  const n = Math.floor(Math.random() * ips);
  const url = `http://edge-1:8080${p}`;
  const res = body && p === '/login'
    ? http.post(url, loginBody(n), { headers: { ...viewer(n), 'Content-Type': 'application/json' }, tags: { name: 'login' } })
    : http.get(url, { headers: { ...viewer(n), ...big }, tags: p === '/login' ? { name: 'login' } : undefined });
  check(res, { 'not limited or failed': (x) => x.status === 200 });
}

export function handleSummary(data) {
  const m = (n) => data.metrics[`${n}{scenario:load}`]?.values ?? {};
  const d = m('http_req_duration');
  const l = data.metrics['http_req_duration{name:login}']?.values ?? {};
  const ok = Object.values(data.metrics).every((x) => Object.values(x.thresholds ?? {}).every((t) => t.ok));
  // One machine-readable line: rate achieved p50 p99 error% dropped verdict, then login p50 p99.
  return { stdout: `RESULT ${rate} ${((m('http_reqs').count ?? 0) / seconds).toFixed(0)} ${d.med?.toFixed(2)} ${d['p(99)']?.toFixed(2)} ${((m('http_req_failed').rate ?? 0) * 100).toFixed(2)} ${m('dropped_iterations').count ?? 0} ${ok ? 'within' : 'OVER'} ${l.med?.toFixed(2)} ${l['p(99)']?.toFixed(2)}\n` };
}
