// Holds a live test of a rule open while scenario.js runs, as the page of the
// rule does: one login, one start, then a request for results every 2
// seconds. Each answer prints one line, so the last line holds the totals.
// scripts/capacity-scenario.sh runs it with CAPTURE=1.
//
// The rule matches the /api/ requests (half of the load) and has the 22
// patterns of a usual list of attacks. BIG_HEADER=N makes it the slowest rule
// the policy limits allow, on the header of N bytes scenario.js then sends.
// LARGE=1 fills the draft to 200 rules, for the cost of compiling it.
import { sleep } from 'k6';
import { call, session } from './admin.js';
import { path, rule } from './lib.js';

export const options = { scenarios: { hold: { executor: 'shared-iterations', vus: 1, iterations: 1, maxDuration: '2h' } } };

const slow = Array.from({ length: 31 }, (_, i) => ({ field: 'http.request.headers', key: 'x-big', operator: 'wildcard', value: `*a*a*a*${i}z` }));
const usual = Array.from({ length: 22 }, (_, i) => `*attack-${i}*`);

export default function () {
  const cookie = session();
  const c = call(cookie, 'GET', '/api/draft').json('config');
  const tested = {
    id: 'live-test',
    expression: __ENV.BIG_HEADER > 0
      ? { combinator: 'or', rules: slow }
      : { combinator: 'or', rules: [{ field: 'http.request.uri.path', operator: 'starts_with', value: '/api/' }, { field: 'http.request.uri.query.decoded', operator: 'wildcard', value: { list: 'live-test' } }] },
    settings: { block: 'block' },
  };
  if (__ENV.LARGE === '1') for (let i = c.rate_limit_rules.length; i < 200; i++) c.rate_limit_rules.push(rule(`fill-${i}`, path('eq', `/fill/${i}`), { algorithm: 'sliding_window', limit: 100, period: '1m' }));
  c.global.lists = { ...c.global.lists, 'live-test': { field: 'http.request.uri.query.decoded', values: usual } };
  c.config_rules = [...(c.config_rules ?? []), tested];
  sleep(Number(__ENV.AFTER || 0));
  const { capture } = call(cookie, 'POST', '/api/capture', { config: c, phase: 'config', rule: tested.id }).json();
  const seen = {};
  for (;;) {
    const a = call(cookie, 'POST', `/api/capture/${capture.id}/results`, { seen }).json();
    if (a.ended) throw new Error(`the live test ended: ${a.ended.reason}`);
    if (a.examples.length > 0) seen[a.replica] = a.examples[a.examples.length - 1].seq;
    console.log(`CAPTURE edges=${a.edges.filter((e) => e.checking).length} ${Object.entries(a.counts).filter(([, n]) => n > 0).map(([k, n]) => `${k}=${n}`).join(' ')} ${a.edges.map((e) => e.problem ?? '').join('')}`);
    sleep(2);
  }
}
