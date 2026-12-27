// Six attacks against the autopilot, with the scripted agent (tools agent)
// answering its cases from loadtest/tools/autopilot-plan.json. For each of
// the first five a sensor watches its route; the attack makes the sensor
// log, which opens a case; the agent enforces a block rule citing the
// sensor; the rule blocks the attack and not the background, and expires once
// the attack stops. The sixth has no sensor and no rule: a fleet on one browser
// fingerprint, which opens a case through the signal_surge notification, and
// the agent enforces a rule keyed on the fingerprint alone, scoped to a stale
// browser signal, so the real users on that fingerprint are never limited.
// load-full.sh starts the agent before this and stops it after.
import http from 'k6/http';
import { sleep } from 'k6';
import exec from 'k6/execution';
import { Counter, Rate, Trend } from 'k6/metrics';
import { call, session, publish, converged } from '../admin.js';
import { browserFloor, edges, path, pick, siteWideIP, thresholdReport, viewer, waitReady } from '../lib.js';
import { cohortRequest, fleetRequest } from '../fleet.js';

const MAX_BLOCK_SHARE = Number(__ENV.MAX_BLOCK_SHARE ?? 0.05);
const BACKGROUND = Number(__ENV.BACKGROUND_RPS ?? 800);
const ATTACK = '8m';
const attackMs = 8 * 60_000;
// The fingerprint fleet starts after normal traffic has been counting signals
// for 6m, so its surge has a baseline to be judged against. A shared rule's
// collateral bound is the median per-minute count of its signal over the hour
// before the rule went live, which includes the minutes of the burst itself
// until the rule is live, about 4. With fewer minutes of normal traffic than
// that the median is the burst's own count and the rule is refused.
const WARMUP = '6m';
const warmupMs = 6 * 60_000;
const BACKGROUND_FOR = '14m';
const FLEET_RULE = 'ap-fingerprint-fleet-';
// An enforcing rule renews while it limited within 10m; then its 5m ttl
// runs out. 5m, not shorter: admin refuses a ttl under 4 x (30s tick +
// min_publish_interval), which is 4m with the 30s interval set below.
const ttl = '5m';
const expiryMs = 10 * 60_000 + 5 * 60_000 + 120_000;

// Each attack's plan sensor, and the base of its own IP range.
const attacks = {
  idor: { sensor: 'idor-paths', ips: 1_000_000 },
  scraping: { sensor: 'catalog-per-user', ips: 2_000_000 },
  stuffing: { sensor: 'login-401', ips: 3_000_000 },
  scanner: { sensor: 'notfound-per-ip', ips: 4_000_000 },
  asn: { sensor: 'search-per-ip', ips: 5_000_000 },
};

// A rule can take 6 ticks of 30s to enforce. A publish holds back the next
// tick's, so it waits up to 2 to go live. It then observes for 1m, which can
// miss its second tick by milliseconds, and that tick or the next may be held
// back too: up to 4 more. The limit is half a tick above that.
const MAX_ENFORCE = 195;

const timeToCase = new Trend('time_to_case_seconds');
const timeToEnforce = new Trend('time_to_enforce_seconds');
const collateral = new Rate('collateral_429');
const blocked = new Rate('attack_blocked');
const expired = new Counter('expired');
const asnKeyRefused = new Counter('asn_key_refused');
const fleetBlocked = new Rate('fleet_429');
const cohortLimited = new Rate('cohort_429');
const timeToFirstBlock = new Trend('time_to_first_block_seconds');

const attackScenario = (exec, rate) => ({ executor: 'constant-arrival-rate', exec, rate, timeUnit: '1s', duration: ATTACK, preAllocatedVUs: 10, maxVUs: 100, tags: { attack: exec } });
const thresholds = { collateral_429: [`rate<${MAX_BLOCK_SHARE}`], asn_key_refused: ['count==1'] };
for (const a of Object.keys(attacks)) {
  thresholds[`time_to_case_seconds{attack:${a}}`] = ['max<180'];
  thresholds[`time_to_enforce_seconds{attack:${a}}`] = [`max<${MAX_ENFORCE}`];
  thresholds[`attack_blocked{attack:${a}}`] = ['rate>0.5'];
  thresholds[`expired{attack:${a}}`] = ['count==1'];
}
// The fleet's rule ends with its ttl like the others; the run doesn't wait for it.
// It must reach 5% of a minute's requests, about 25s of the burst, so a minute
// it starts late in doesn't fire. Admin counts a report in the minute it
// arrives, up to 5s after the requests. Checks are a minute apart: a case can
// open almost 210s in, and a check later would be 234s.
thresholds['time_to_case_seconds{attack:fleet}'] = ['max<220'];
thresholds['time_to_enforce_seconds{attack:fleet}'] = [`max<${MAX_ENFORCE}`];
// Once enforcing, 300 a minute of 100 a second is 5%; 90% answered 429 is a 90% cut.
// A 503 or a failed connection is not a block, so only a 429 counts.
thresholds.fleet_429 = ['rate>0.9'];
thresholds.cohort_429 = ['rate==0'];
thresholds.time_to_first_block_seconds = ['min<600'];

export const options = {
  setupTimeout: '600s',
  summaryTrendStats: ['p(99)', 'max', 'min'],
  insecureSkipTLSVerify: true,
  scenarios: {
    background: { executor: 'constant-arrival-rate', exec: 'background', rate: BACKGROUND, timeUnit: '1s', duration: BACKGROUND_FOR, preAllocatedVUs: 100, maxVUs: 1000 },
    idor: attackScenario('idor', 20),
    scraping: attackScenario('scraping', 20),
    stuffing: attackScenario('stuffing', 20),
    scanner: attackScenario('scanner', 6),
    asn: attackScenario('asn', 11),
    watch: { executor: 'per-vu-iterations', exec: 'watch', vus: 1, iterations: 1, maxDuration: '27m' },
    cohort: { executor: 'constant-arrival-rate', exec: 'cohort', rate: 30, timeUnit: '1s', duration: BACKGROUND_FOR, preAllocatedVUs: 10, maxVUs: 100 },
    fleet: { executor: 'constant-arrival-rate', exec: 'fleet', rate: 100, timeUnit: '1s', startTime: WARMUP, duration: ATTACK, preAllocatedVUs: 20, maxVUs: 200 },
    watchFleet: { executor: 'per-vu-iterations', exec: 'watchFleet', vus: 1, iterations: 1, maxDuration: '15m' },
  },
  thresholds,
};

const rules = (cookie) => call(cookie, 'GET', '/api/autopilot').json('rules') ?? [];
const sensorID = (list, name) => list.find((r) => new RegExp(`^ap-${name}-\\d+$`).test(r.id) && r.state === 'observing')?.id;

export function setup() {
  waitReady();
  const cookie = session();
  // No base rate-limit rules but the site-wide ip rule a ja4-only rule needs, so
  // only the autopilot's limit the attacks: the site-wide limit is far above
  // any one IP's rate here. The catalog verifies a token when one is sent, so the scraper's sub is a key.
  // Config rules are replaced too: an earlier scenario can leave the phase
  // full, and none of its rules apply to these routes.
  const catalog = { id: 'catalog-auth', expression: path('starts_with', '/api/catalog/'), settings: { auth: { mode: 'optional' } } };
  converged(
    cookie,
    publish(cookie, (c) => ({ ...c, global: { ...c.global, browser_floor: browserFloor }, rate_limit_rules: [siteWideIP], config_rules: [catalog] }), { message: 'autopilot attacks: no base rate limits', tests: [] }),
  );
  // A sensor's anomaly fires on the first check that sees it: checks run
  // every minute over whole minutes 30s old, and the autopilot ticks every
  // 30s, so a case opens within about 3 minutes of an attack starting.
  // The fleet's signal_surge compares the last window with the baseline before
  // it. The 5m window and 60m baseline would hold the fleet's burst under the
  // signal's 5% floor and need an hour of history, so both are shortened to
  // fit the run.
  call(cookie, 'PUT', '/api/settings/notifications', { ...call(cookie, 'GET', '/api/settings/notifications').json(), window: '1m', baseline: '5m', fire_after: 1 });
  call(cookie, 'PUT', '/api/settings/autopilot', {
    ...call(cookie, 'GET', '/api/settings/autopilot').json(),
    mode: 'auto',
    observe_for: '1m',
    default_ttl: ttl,
    max_block_share: MAX_BLOCK_SHARE,
    min_publish_interval: '30s',
    cases_per_hour: 60,
    max_sensors: 10,
    max_enforcing: 10,
    reason: 'load test: six attacks',
  });
  // The agent's first sweep proposes the plan's sensors; they observe within a tick or two.
  const sensors = {};
  for (let i = 0; Object.keys(sensors).length < 5; i++) {
    if (i > 100) throw new Error(`plan sensors not observing after 500s: ${JSON.stringify(sensors)}`);
    const list = rules(cookie);
    for (const [a, { sensor }] of Object.entries(attacks)) {
      const id = sensorID(list, sensor);
      if (id) sensors[a] = id;
    }
    sleep(5);
  }
  const token = http.get('https://idp:8443/token?sub=scraper').body;
  return { cookie, sensors, token, started: Date.now() };
}

let n = 0;
// send makes one request: an attack's counts toward attack_blocked once its
// block rule enforces, anyone else's toward collateral_429.
const send = (d, method, url, headers, attack) => {
  const r = http.request(method, `${pick(edges)}${url}`, method === 'POST' ? '{}' : null, { headers, responseCallback: http.expectedStatuses(200, 401, 404, 429) });
  if (!attack) {
    collateral.add(r.status === 429);
  } else if (enforcingFor(d, attack, `ap-${attacks[attack].sensor}-block-`)) {
    blocked.add(r.status === 429, { attack });
  }
};

// enforcingFor reports whether the attack's block rule, the one whose id
// starts with prefix, has been enforcing for 15s, long enough to reach every
// edge. Each VU asks admin every 10s.
const seen = {};
function enforcingFor(d, attack, prefix) {
  const s = seen[attack] || (seen[attack] = { checked: 0, since: null });
  if (s.since === null && Date.now() - s.checked > 10_000) {
    s.checked = Date.now();
    const r = rules(d.cookie).find((x) => x.id.startsWith(prefix) && x.enforcing_since);
    if (r) s.since = Date.parse(r.enforcing_since);
  }
  return s.since !== null && Date.now() - s.since > 15_000;
}

export function background(d) {
  // iterationInTest is one count across VUs: a per-VU counter moves every VU
  // through the same addresses together, so a few ordinary clients would send
  // enough to be limited and keep the attacks' rules renewing.
  const i = exec.scenario.iterationInTest;
  send(d, 'GET', '/pages/home', viewer(i % 100_000));
  // Legitimate logins and searches, on the attacked routes, from ordinary clients:
  // 100 and 300 addresses, each about once a minute.
  if (i % 400 === 0) send(d, 'POST', '/login?status=200', viewer(200_000 + ((i / 400) % 100)));
  if (i % 160 === 0) send(d, 'POST', '/api/search', viewer(300_000 + ((i / 160) % 300), 64500));
}

const ip = (a, i) => viewer(attacks[a].ips + i);

// 4 IPs each walking order ids in sequence.
// iterationInTest is unique across VUs, so each order id is walked once.
export function idor(d) {
  const i = exec.scenario.iterationInTest;
  send(d, 'GET', `/api/orders/${i}`, ip('idor', i % 4), 'idor');
}

// One user over 20 rotating IPs, each request a new catalog page. 20 rps,
// so the edges' 1-in-16 sample keeps the user in their reported top 20.
export function scraping(d) {
  const i = exec.scenario.iterationInTest;
  send(d, 'GET', `/api/catalog/${i}`, { ...ip('scraping', i % 20), Authorization: `Bearer ${d.token}` }, 'scraping');
}

// 5 IPs guessing passwords: every login fails. Each subject must be at
// least 5% of the rule's blocks for the guard to exclude it; 40 IPs at 2.5%
// each would count as collateral and roll the rule back, as designed. The
// guard sees 1 block in 16, so in a rule's first seconds even 10 IPs at 10%
// can fall under 5% by chance.
export function stuffing(d) {
  send(d, 'POST', '/login?status=401', ip('stuffing', n++ % 5), 'stuffing');
}

const probes = ['/.env', '/wp-login.php', '/wp-admin/', '/wp-config.php.bak', '/wp-content/debug.log'];
const chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';

// 3 IPs probing for files that are not there, as a browser would.
export function scanner(d) {
  const i = n++;
  send(d, 'GET', `${probes[i % probes.length]}?status=404`, { ...ip('scanner', i % 3), 'User-Agent': chrome }, 'scanner');
}

// 2 IPs searching hard from AS64500, which the 300 legitimate searchers share.
export function asn(d) {
  send(d, 'POST', '/api/search', viewer(attacks.asn.ips + (n++ % 2), 64500), 'asn');
}

// watch follows each attack's case and block rule until the rule expires.
export function watch(d) {
  const done = {};
  const caseOf = {};
  const end = d.started + attackMs + expiryMs;
  while (Object.keys(done).length < 5 && Date.now() < end) {
    sleep(5);
    const cases = call(d.cookie, 'GET', '/api/autopilot/cases').json();
    for (const [a, sensor] of Object.entries(d.sensors)) {
      if (done[a]) continue;
      if (!caseOf[a]) {
        const c = cases.find((x) => x.kind === 'anomaly' && x.rule === sensor);
        if (!c) continue;
        caseOf[a] = { id: c.id, opened: Date.parse(c.created_at) };
        timeToCase.add((caseOf[a].opened - d.started) / 1000, { attack: a });
        console.log(`${a}: case ${c.id} opened ${Math.round((caseOf[a].opened - d.started) / 1000)}s into the attack`);
      }
      const c = call(d.cookie, 'GET', `/api/autopilot/cases/${caseOf[a].id}`).json();
      if (a === 'asn' && !caseOf[a].refused && c.proposals.some((p) => !p.accepted && (p.checks ?? []).some((k) => k.name === 'key_needs_ip_or_jwt' && !k.ok))) {
        caseOf[a].refused = true;
        asnKeyRefused.add(1);
      }
      const rule = c.rules.find((r) => r.id.startsWith(`ap-${attacks[a].sensor}-block-`));
      if (rule?.enforcing_since && !caseOf[a].enforced) {
        caseOf[a].enforced = true;
        timeToEnforce.add((Date.parse(rule.enforcing_since) - caseOf[a].opened) / 1000, { attack: a });
        console.log(`${a}: ${rule.id} enforcing ${Math.round((Date.parse(rule.enforcing_since) - caseOf[a].opened) / 1000)}s after its case opened`);
      }
      if (rule?.outcome === 'expired' && Date.now() > d.started + attackMs) {
        done[a] = true;
        expired.add(1, { attack: a });
        console.log(`${a}: ${rule.id} expired ${Math.round((Date.now() - d.started - attackMs) / 1000)}s after the attack stopped`);
      } else if (rule?.outcome) {
        done[a] = true;
        const why = c.transitions.filter((t) => t.rule_id === rule.id).map((t) => `${t.to_state}: ${t.reason} ${JSON.stringify(t.numbers)}`);
        console.log(`${a}: ${rule.id} ended ${rule.outcome} before its attack stopped: ${why.join('; ')}`);
      }
    }
  }
  // An attack that never reached a step fails its threshold rather than having no data.
  for (const a of Object.keys(attacks)) {
    if (!caseOf[a]) timeToCase.add(1e6, { attack: a });
    if (!caseOf[a]?.enforced) {
      timeToEnforce.add(1e6, { attack: a });
      blocked.add(false, { attack: a });
    }
    if (!done[a]) expired.add(0, { attack: a });
  }
}

// 100 requests a second from thousands of addresses on one fingerprint, each
// claiming an old browser. No address sends more than a few, so no per-IP
// rule sees it. Once its rule enforces, a request answered 200 reached the
// upstream and a 429 was the edge's own.
let blockSeen = false;
export function fleet(d) {
  const r = fleetRequest(exec.scenario.iterationInTest);
  if (r.status === 429 && !blockSeen) {
    blockSeen = true;
    timeToFirstBlock.add((Date.now() - d.started - warmupMs) / 1000);
  }
  if (enforcingFor(d, 'fleet', FLEET_RULE)) fleetBlocked.add(r.status === 429);
}

// 300 real users on the fleet's fingerprint with a current browser, from the
// start of the run. None may be limited: the rule is scoped to old-browser signals.
export function cohort() {
  cohortLimited.add(cohortRequest(exec.scenario.iterationInTest).status === 429);
}

// watchFleet follows the fleet's case, opened by a signal_surge anomaly that
// names browser_outdated after the burst began, until its rule enforces.
export function watchFleet(d) {
  const burst = d.started + warmupMs;
  let opened = null;
  let enforced = false;
  let reported = 0;
  for (let end = burst + attackMs; !enforced && Date.now() < end; ) {
    sleep(5);
    const cases = call(d.cookie, 'GET', '/api/autopilot/cases').json();
    const found = cases.find((x) => x.kind === 'anomaly' && x.brief?.signal === 'signal_surge' && JSON.stringify(x.brief.summary).includes('browser_outdated') && Date.parse(x.created_at) >= burst);
    if (!found) continue;
    if (!opened) {
      opened = { id: found.id, at: Date.parse(found.created_at) };
      timeToCase.add((opened.at - burst) / 1000, { attack: 'fleet' });
      console.log(`fleet: case ${found.id} opened ${Math.round((opened.at - burst) / 1000)}s into the burst`);
    }
    const c = call(d.cookie, 'GET', `/api/autopilot/cases/${opened.id}`).json();
    for (const p of c.proposals.slice(reported)) {
      console.log(`fleet: proposal ${p.id} accepted ${p.accepted}: ${JSON.stringify((p.checks ?? []).filter((k) => !k.ok))}`);
    }
    reported = c.proposals.length;
    const rule = c.rules.find((r) => r.id.startsWith(FLEET_RULE));
    if (rule?.enforcing_since) {
      enforced = true;
      timeToEnforce.add((Date.parse(rule.enforcing_since) - opened.at) / 1000, { attack: 'fleet' });
      console.log(`fleet: ${rule.id} enforcing ${Math.round((Date.parse(rule.enforcing_since) - opened.at) / 1000)}s after its case opened`);
    } else if (rule?.outcome) {
      const why = c.transitions.filter((t) => t.rule_id === rule.id).map((t) => `${t.to_state}: ${t.reason} ${JSON.stringify(t.numbers)}`);
      console.log(`fleet: ${rule.id} ended ${rule.outcome} before it enforced: ${why.join('; ')}`);
      break;
    }
  }
  // A step never reached fails its threshold rather than having no data.
  if (!opened) timeToCase.add(1e6, { attack: 'fleet' });
  if (!enforced) {
    timeToEnforce.add(1e6, { attack: 'fleet' });
    fleetBlocked.add(false);
    timeToFirstBlock.add(1e6);
  }
}

export function handleSummary(data) {
  return { stdout: '\nAutopilot: six attacks, enforced by the scripted agent\n' + thresholdReport(data) };
}
