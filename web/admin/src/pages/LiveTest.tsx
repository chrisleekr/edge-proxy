import { type ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import { api, type Config, type JsonObject, type Phase, Problem, type Rule, useCan } from '../api';
import { Button, Card, Confirm, ErrorBox, Notice, plural, useNow } from '../ui';
import { clock, count } from './Fleet';

// A test of the rule on screen on the requests arriving now. Edges run it, off
// the path of the requests, while this page keeps asking for results.

interface Text {
  attr: string;
  same?: boolean;
  before: string;
  match?: string;
  after?: string;
  skipped?: number;
  dropped?: number;
}

export interface Example {
  at: number;
  class: Class;
  change?: 'block' | 'unblock' | 'unmatch';
  by?: string;
  live?: boolean;
  other_host?: boolean;
  why?: { condition: number; says: 'yes' | 'no' | 'unknown'; pattern?: string; hidden?: boolean; text?: Text }[];
  key?: { part: string; value?: string; missing?: boolean; unknown?: boolean }[];
  notes?: string[];
  replaced_by?: string;
  line: JsonObject;
}

export type Class = 'change' | 'match' | 'no_match' | 'unknown';
type Held = { seq: number; edge: string; example: Example };
// Shown is a request on the page. Which edge had it is not known of a past one.
type Shown = { key: string; edge?: string; example: Example };
export type Counts = Partial<Record<string, number>>;
type Reason = 'stopped' | 'page_gone' | 'background' | 'time_limit' | 'canary' | 'taken_over';

interface Capture {
  id: string;
  by: string;
  rule: string;
  started_at: string;
  ends_at: string;
}

interface Answer {
  replica: string;
  edges: { instance: string; checking: boolean; problem?: string }[];
  counts: Counts;
  examples: Held[];
  ended?: { reason: Reason; by: string };
}

interface Run {
  capture: Capture;
  conditions: string[];
  new_rule: boolean;
  // version is what was tested, to tell when what is on screen moved on.
  version: string;
  edges: Answer['edges'];
  counts: Counts;
  examples: Record<Class, (Held & { replica: string })[]>;
  seen: Record<string, number>;
  ended?: Answer['ended'];
  error?: string;
}

const every = 2000;
// People start a test and send a request from another tab, so a hidden page
// keeps it going for a while.
const hiddenMax = 5 * 60_000;
const keeps: Record<Class, number> = { change: 100, match: 100, no_match: 50, unknown: 50 };

// merged adds an answer to what the page shows. The replicas of admin each hold
// their own examples, so each has its own place to go on from.
function merged(r: Run, a: Answer): Run {
  const examples = { ...r.examples };
  for (const h of a.examples) {
    const c = h.example.class;
    examples[c] = [{ ...h, replica: a.replica }, ...examples[c]].slice(0, keeps[c]);
  }
  const last = a.examples.at(-1)?.seq;
  const { error: _, ...rest } = r;
  return { ...rest, edges: a.edges, counts: a.counts, examples, seen: last === undefined ? { ...r.seen, [a.replica]: r.seen[a.replica] ?? 0 } : { ...r.seen, [a.replica]: last } };
}

function useLiveTest() {
  const [run, setRun] = useState<Run>();
  // The poll and the goodbye read the newest run without starting over.
  const now = useRef<Run>(undefined);
  const here = useRef(true);
  const set = (r: Run | undefined) => {
    now.current = r;
    setRun(r);
  };
  const id = run?.ended ? undefined : run?.capture.id;

  // The browser finishes a keepalive request after the page is gone. It is a
  // courtesy: without it the test ends 10 seconds after the last poll.
  const bye = (capture: string) => void fetch(`/api/capture/${capture}/stop`, { method: 'POST', keepalive: true, headers: { 'Content-Type': 'application/json' }, body: '{"reason":"page_gone"}' }).catch(() => undefined);

  const stop = async (reason: 'stopped' | 'background') => {
    const r = now.current;
    if (!r || r.ended) return;
    try {
      const { ended } = await api<Pick<Answer, 'ended'>>('POST', `/api/capture/${r.capture.id}/stop`, { reason });
      if (ended && now.current?.capture.id === r.capture.id) set({ ...now.current, ended });
    } catch (e) {
      if (now.current?.capture.id === r.capture.id) set({ ...now.current, error: `Could not stop it: ${(e as Error).message}. It stops by itself 10 seconds after you leave this page.` });
    }
  };

  useEffect(() => {
    here.current = true;
    const leave = () => {
      const r = now.current;
      if (r && !r.ended) bye(r.capture.id);
    };
    window.addEventListener('pagehide', leave);
    return () => {
      here.current = false;
      window.removeEventListener('pagehide', leave);
      leave();
    };
  }, []);

  useEffect(() => {
    if (!id) return;
    let over = false;
    let timer: ReturnType<typeof setTimeout>;
    let hiddenAt = document.hidden ? Date.now() : 0;
    // A browser holds back the timers of a hidden page, which can end the test
    // before hiddenMax. The answer may come when the page is back in view.
    let wasHidden = document.hidden;
    const seen = () => {
      hiddenAt = document.hidden ? Date.now() : 0;
      wasHidden ||= document.hidden;
    };
    document.addEventListener('visibilitychange', seen);
    const ask = async () => {
      if (hiddenAt && Date.now() - hiddenAt >= hiddenMax) await stop('background');
      const r = now.current;
      if (over || !r || r.ended) return;
      try {
        const a = await api<Answer>('POST', `/api/capture/${id}/results`, { seen: r.seen });
        // A new version may have started while this answer was on its way.
        if (over || now.current?.capture.id !== id || now.current.ended) return;
        if (a.ended) set({ ...now.current, ended: a.ended.reason === 'page_gone' && wasHidden ? { ...a.ended, reason: 'background' } : a.ended });
        else set(merged(now.current, a));
        wasHidden = document.hidden;
      } catch (e) {
        if (over || now.current?.capture.id !== id) return;
        // Signed out, or no longer allowed: asking again would not help.
        if (e instanceof Problem && e.status >= 400 && e.status < 500) set({ ...now.current, ended: { reason: 'stopped', by: '' }, error: e.message });
        else set({ ...now.current, error: 'Admin does not answer. If that lasts 10 seconds, the test stops.' });
      }
      if (!over) timer = setTimeout(() => void ask(), every);
    };
    void ask();
    return () => {
      over = true;
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', seen);
    };
    // stop only reads refs, and is new on every render.
    // oxlint-disable-next-line react/exhaustive-deps
  }, [id]);

  const start = async (config: Config, phase: Phase, rule: Rule, version: string, takeOver?: string) => {
    const s = await api<{ capture: Capture; conditions: string[]; new_rule: boolean }>('POST', '/api/capture', { config, phase, rule: rule.id, ...(takeOver ? { take_over: takeOver } : {}) });
    if (!here.current) return bye(s.capture.id);
    set({ ...s, version, edges: [], counts: {}, examples: { change: [], match: [], no_match: [], unknown: [] }, seen: {} });
  };
  return { run, start, stop: () => stop('stopped') };
}

// useVersion is what a test's answer depends on, as text: the rule and the value
// lists it may name, which can change without it.
export function useVersion(config: Config | undefined, rule: Rule | undefined) {
  const lists = config?.global.lists;
  // Saving sorts the names, which changes nothing.
  const text = useMemo(() => JSON.stringify(Object.entries(lists ?? {}).sort(([a], [b]) => (a < b ? -1 : 1))), [lists]);
  return rule && JSON.stringify(rule) + text;
}

// The live version of a rule is found by its ID, so without this a rule given a
// new ID would seem to change nothing for what only the old one matches.
export const AsNew = () => <p className="max-w-prose text-body">The live policy has no rule with this ID, so this was checked as a new rule. If you changed the ID, requests that only the old rule matches are not shown as a change.</p>;

// LiveTest offers the test and shows its results. rule is undefined while the
// one on screen has a problem or is being checked; config holds it in place.
export function LiveTest({ config, phase, rule, live }: { config: Config | undefined; phase: Phase; rule: Rule | undefined; live: boolean }) {
  const has = useCan();
  const can = has('config.publish') && has('stats.read');
  const t = useLiveTest();
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<unknown>();
  const [other, setOther] = useState<Capture>();
  const run = t.run;
  const on = !!run && !run.ended;
  const version = useVersion(config, rule);
  const moved = !!run && !!rule && version !== run.version;

  const start = async (takeOver?: string) => {
    if (!config || !rule || !version) return;
    setStarting(true);
    setError(undefined);
    try {
      await t.start(config, phase, rule, version, takeOver);
    } catch (e) {
      const c = e instanceof Problem && e.status === 409 ? await api<{ capture: Capture | null }>('GET', '/api/capture').then((r) => r.capture, () => null) : null;
      if (c) setOther(c);
      else setError(e);
    }
    setStarting(false);
  };

  const button = (label: string) => (
    <Button variant={on ? 'default' : 'primary'} disabled={starting || !rule} onClick={() => void start(on ? run.capture.id : undefined)}>
      {label}
    </Button>
  );
  return (
    <Card
      title="Live traffic"
      region
      info="Runs this rule on the requests arriving now and shows which ones match. It changes no answer and needs no publish. Requests are shown on this page only and are not saved."
    >
      <div className="flex flex-col gap-4 text-sm">
        {!can ? (
          <p className="max-w-prose text-body">Only people who can publish can do this, because it shows visitors' addresses and full requests.</p>
        ) : (
          <>
            {!run && <p className="max-w-prose text-body">{live ? 'See the requests this rule matches as they arrive.' : 'See which of the requests arriving now this rule would match, before you publish it. Nothing is blocked by the test.'}</p>}
            <div className="flex flex-wrap items-center gap-3">
              {on && (
                // While a new version starts, this would stop the one it replaces.
                <Button disabled={starting} onClick={() => void t.stop()}>
                  Stop
                </Button>
              )}
              {!on && button(run ? 'Start again' : live ? 'Watch live traffic' : 'Test on live traffic')}
              {on && moved && button('Test the new version')}
              {!rule && <span className="text-body">Fix or finish the rule to test it.</span>}
            </div>
            <ErrorBox error={error} />
            {run?.new_rule && <AsNew />}
            {run && <Results run={run} phase={phase} live={live} moved={moved} />}
          </>
        )}
      </div>
      {other && (
        <Confirm title={`${other.by} is testing ${other.rule}`} action="Take over" onClose={() => setOther(undefined)} onConfirm={() => void start(other.id)}>
          Only one test runs at a time. This one runs until {clock(Date.parse(other.ends_at), false)} at the latest. If you take over, it stops, and its page says that you did.
        </Confirm>
      )}
    </Card>
  );
}

const endWords: Record<Reason, string> = {
  stopped: 'Stopped.',
  page_gone: 'Stopped, because you left this page, or it could not reach admin for 10 seconds, for example while the computer slept.',
  background: 'Stopped, because this page was in the background.',
  time_limit: 'Stopped after 2 hours, the longest a test runs.',
  canary: 'Stopped, because a canary started. Test again when it is done.',
  taken_over: 'Stopped.',
};

const tabs: { key: Class; label: string }[] = [
  { key: 'change', label: 'Would change' },
  { key: 'match', label: 'Matches' },
  { key: 'no_match', label: "Don't match" },
  { key: 'unknown', label: "Can't tell" },
];

function Results({ run, phase, live, moved }: { run: Run; phase: Phase; live: boolean; moved: boolean }) {
  const n = (k: string) => run.counts[k] ?? 0;
  const shown = (c: Class) => run.examples[c].map((h) => ({ ...h, key: `${h.replica} ${h.seq}` }));
  return (
    <>
      {run.ended ? (
        <Notice tone="amber">
          {run.ended.reason === 'taken_over' ? `Stopped, because ${run.ended.by} started another test.` : endWords[run.ended.reason]} {run.error}
        </Notice>
      ) : (
        <Edges run={run} />
      )}
      {!run.ended && run.error && <Notice tone="amber">{run.error}</Notice>}
      {moved && <p className="text-body">Results are for the rule as it was at {clock(Date.parse(run.capture.started_at), false)}.</p>}
      <Totals n={n} phase={phase} live={live} />
      {(n('checked') > 0 || tabs.some((t) => run.examples[t.key].length > 0)) && (
        <Requests
          examples={{ change: shown('change'), match: shown('match'), no_match: shown('no_match'), unknown: shown('unknown') }}
          conditions={run.conditions}
          rule={run.capture.rule}
          phase={phase}
          live={live}
          tooLong={n('too_long')}
          about={(k, tab) => `A few requests of each kind are sent each second. Here ${k === keeps[tab] ? `are the newest ${k}` : k === 1 ? 'is the one' : `are the ${k}`} of this kind, newest first. The counts above cover every request checked.`}
        />
      )}
    </>
  );
}

// Requests shows the requests a test kept, one kind at a time. about says what
// a list of k of them is.
export function Requests({ examples, conditions, rule, phase, live, past = false, tooLong, about }: { examples: Record<Class, Shown[]>; conditions: string[]; rule: string; phase: Phase; live: boolean; past?: boolean; tooLong: number; about: (k: number, tab: Class) => string }) {
  const [picked, setPicked] = useState<Class>();
  const [more, setMore] = useState(10);
  // Until a person picks one, show the first kind that has something.
  const shown = tabs.filter((t) => examples[t.key].length > 0 || (t.key !== 'unknown' && !(t.key === 'change' && live)));
  const tab = picked ?? shown.find((t) => examples[t.key].length > 0)?.key ?? 'match';
  const list = examples[tab];
  return (
    <div className="flex flex-col gap-3">
      <div role="group" aria-label="Requests to show" className="flex flex-wrap gap-2">
        {shown.map((t) => (
          <button
            key={t.key}
            type="button"
            aria-pressed={tab === t.key}
            onClick={() => setPicked(t.key)}
            className="rounded-full px-3 py-1 text-sm shadow-field hover:bg-soft aria-pressed:bg-brand aria-pressed:text-on-brand"
          >
            {t.label} ({examples[t.key].length})
          </button>
        ))}
      </div>
      <p className="text-body">
        {list.length === 0 ? (past ? 'None.' : 'None to show yet.') : about(list.length, tab)}
        {tooLong > 0 && ` ${plural(tooLong, 'request was', 'requests were')} too long to show.`}
      </p>
      <ul className="flex flex-col gap-4">
        {list.slice(0, more).map((h) => (
          <Request key={h.key} h={h} conditions={conditions} rule={rule} phase={phase} past={past} />
        ))}
      </ul>
      {list.length > more && (
        <div>
          <Button onClick={() => setMore(more + 20)}>Show {past ? 'more' : 'older ones'}</Button>
        </div>
      )}
    </div>
  );
}

function Edges({ run }: { run: Run }) {
  const { edges, capture } = run;
  const checking = edges.filter((e) => e.checking).length;
  // An edge joins within a couple of seconds, more when admin was failing.
  const late = useNow(5000) - Date.parse(capture.started_at) > 15_000;
  return (
    <div className="flex flex-col gap-1 text-body">
      <p role="status">
        <span className="font-medium text-heading">{checking === 0 ? 'Waiting for the edges to join…' : `Checking on ${checking} of ${plural(edges.length, 'edge')}.`}</span> Stops when you leave this page, at {clock(Date.parse(capture.ends_at), false)} at the latest.
      </p>
      {edges.flatMap((e) => {
        const why = e.problem ? `does not take part. ${e.problem}` : !e.checking && late ? "has not joined. It may run an older version that can't." : '';
        return why ? [<p key={e.instance}><code>{e.instance}</code> {why}</p>] : [];
      })}
    </div>
  );
}

const percent = (part: number, of: number) => (part > 0 && part * 100 < of ? 'under 1%' : `${Math.floor((part * 100) / of)}%`);

// Totals says how much was checked before what was found, so a quiet screen is
// not read as "nothing matches".
function Totals({ n, phase, live }: { n: (k: string) => number; phase: Phase; live: boolean }) {
  const [arrived, early, checked, matched] = [n('arrived'), n('early'), n('checked'), n('matched')];
  if (arrived === 0) return <p className="text-base font-medium text-heading">No request has arrived yet.</p>;
  const could = arrived - early;
  const missed = [
    [n('over_limit'), 'over what an edge may check in a second (200 requests, or 20 ms of work)'],
    [n('busy'), 'while an edge was busy'],
    [n('behind'), 'while an edge was still checking others'],
  ].filter(([k]) => (k as number) > 0);
  const others = could - n('live');
  const slow = n('rule_runs') > 0 ? n('rule_nanos') / n('rule_runs') / 1e6 : 0;
  return (
    <div className="flex max-w-prose flex-col gap-2 text-body">
      <p className="text-base font-medium text-heading">
        {plural(arrived, 'request')} arrived, {checked >= could ? (early > 0 ? `${count(checked)} were checked.` : 'all were checked.') : `${count(checked)} were checked (${percent(checked, could)}). The numbers below are from those.`}
      </p>
      {early > 0 && <p>{count(early)} were refused before any rule ran, for example for an unusable path.</p>}
      {missed.length > 0 && <p>Not checked, so that the test never slows traffic: {missed.map(([k, w]) => `${count(k as number)} ${w}`).join(', ')}.</p>}
      {missed.length > 0 && n('live') > 0 && (
        <p>
          The live version of this rule matched {count(n('live'))} of all requests, and {percent(n('live_checked'), n('live'))} of those were checked{others > 0 && `, against ${percent(checked - n('live_checked'), others)} of the rest`}. So these numbers show more matches than an even share would.
        </p>
      )}
      <Effects n={n} phase={phase} live={live} />
      {matched === 0 && checked > 0 && n('unmatch') === 0 && (
        <p>
          {checked < could
            ? `None of the ${count(checked)} checked requests match. ${count(could - checked)} were not checked, so a match may have been missed.`
            : n('unknown') > 0
              ? 'No request is known to match, but some can\'t be told.'
              : 'Nothing like this arrived while you watched.'}{' '}
          It does not show that the rule works. Send a test request to see it match.
        </p>
      )}
      {slow >= 0.1 && <p className="font-medium text-heading">This rule is slow: {slow.toFixed(1)} ms for each request. Publishing it adds that to every request.</p>}
    </div>
  );
}

// Effects says how many match the rule, and what became of them. say words a
// count that is not the plain number.
export function Effects({ n, phase, live, past = false, say = (k) => count(n(k)) }: { n: (k: string) => number; phase: Phase; live: boolean; past?: boolean; say?: (k: string) => string }) {
  const matched = n('matched');
  const today = past ? '' : ' today';
  const lines: [string, string][] = [
    ['would_block', 'got through and would be blocked'],
    ['refused', live ? 'were refused' : `were refused${today}, and still would be`],
    ['through', live ? 'went through' : `went through${today}, and still would`],
    ['would_unblock', `were refused${today} and no longer would be by these rules. Later checks did not run on them.`],
    ['untold', `can't be told: the outcome depends on something that ${past ? 'the log does not hold' : 'was not kept'}, or on a check that did not run`],
  ];
  return (
    <>
      <ul className="flex flex-col gap-1">
        <li className="font-medium text-heading">{say('matched')} match this rule</li>
        {phase === 'config' && lines.map(([k, w]) => n(k) > 0 && <li key={k} className="pl-4">{say(k)} {w}</li>)}
        {n('unmatch') > 0 && <li className="pl-4">{say('unmatch')} that the live rule {past ? 'matched' : 'matches'} would no longer match</li>}
        <li>{say('unmatched')} don't match</li>
        {n('unknown') > 0 && <li>{say('unknown')} can't be told, because the rule reads something that {past ? 'their log line does not hold' : 'is not kept for a test'}, such as the body</li>}
      </ul>
      {phase === 'rate_limit' && matched > 0 && <p>This rule would count those that match. How many would go over the limit is not known from a test: publish the rule as log only to see that.</p>}
    </>
  );
}

const text = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '');

const noteWords: Record<string, string> = {
  earlier: 'It was refused earlier, so this rule would not act on it.',
  trusted: 'An always-allow rule or the allowlist lets this client through, so this rule would not act on it.',
  expired: 'The rule has expired, so it would not act.',
  status: 'The rule counts other response statuses, so it would not count this one.',
  missing_skip: 'It lacks a value the rule counts by, so it would not be counted.',
  missing_ip: 'It lacks a value the rule counts by, so it would be counted by its address.',
  missing_reject: 'It lacks a value the rule counts by, so it would be refused with 400.',
  untold: "The outcome can't be told: it depends on something that was not kept, or on a check that did not run.",
};

// actionWords say how a request ended when it did not simply go through.
const actionWords: Record<string, string> = {
  blocked: 'Blocked',
  banned: 'Refused, because the client is banned',
  auth: 'Refused for its sign-in token',
  backstop: 'Refused by the backstop limit',
  rate_limited: 'Refused over a rate limit',
  rate_limit_key: 'Refused, because it lacks a value a rate limit counts by',
  rate_limit_unavailable: 'Refused, because a rate limit could not be checked',
  payload_too_large: 'Refused for the size of its body',
  body_timeout: 'Refused, because its body came too slowly',
  body_invalid: 'Refused, because its body could not be read',
  upstream_timeout: 'Went through, but the upstream was too slow',
  upstream_error: 'Went through, but the upstream failed',
  upstream_tls: 'Went through, but the upstream failed',
  client_gone: 'The client left before the answer',
  shutdown: 'Cut off, because the edge was shutting down',
};

// outcome says what happened to a request and what the draft would do.
function outcome(x: Example, rule: string, phase: Phase, past: boolean): string[] {
  const action = text(x.line['edge.action']);
  const decided = text(x.line['edge.decided_by']);
  const by = x.by && x.by !== rule ? ` by rule ${x.by}` : '';
  const out = [`${action === 'allow' ? (x.line['edge.upstream_answered'] === true ? 'Went through' : 'Answered by the edge') : (actionWords[action] ?? `Ended as ${action}`)}, ${text(x.line['http.response.status_code'])}${action !== 'allow' && decided ? `, by rule ${decided}` : ''}.`];
  if (x.change === 'block') out.push(`It would be blocked${by}.`);
  else if (x.change === 'unblock') out.push('These rules would no longer refuse it. Later checks did not run on it.');
  else if (x.change === 'unmatch') out.push(`The live rule matches it, this version does not.${x.by ? ` It would still be blocked${by}.` : ''}`);
  else if (x.class === 'match') out.push(x.by && !x.live ? `It would still be blocked${by}.` : 'It matches this rule.');
  else if (x.class === 'unknown') out.push("Whether it matches can't be told.");
  else out.push(x.other_host ? 'This rule is not for its host.' : 'It does not match this rule.');
  // Without this, a condition below that can't be told would seem to contradict the answer.
  if (past && x.live && x.why?.some((y) => y.says === 'unknown')) out.push(`The log line records which rules matched, and this one did${x.class === 'no_match' ? ' not' : ''}.`);
  // What the live rule did is on the line, for a match that did not decide.
  const did = x.live && action === 'allow' ? (x.line['edge.matched_rules'] as { rule: string; result: string }[] | undefined)?.find((m) => m.rule === rule)?.result : undefined;
  if (did === 'overridden') out.push("Its block did not apply: another rule's setting won, or an always-allow rule let the request through.");
  if (did === 'logged') out.push('It only recorded the request, as it is set to log or its kill switch is on.');
  for (const k of x.notes ?? []) if (noteWords[k]) out.push(noteWords[k]);
  if (x.replaced_by) out.push(`Rule ${x.replaced_by} replaces this one for it.`);
  if (phase === 'rate_limit' && x.key?.length)
    out.push(`Counted by ${x.key.map((k) => (k.value ? `${k.part} ${k.value}` : `${k.part} (${k.missing ? 'it has none' : k.unknown ? "can't be told" : k.part === 'constant' ? 'all together' : 'value not shown'})`)).join(' and ')}.`);
  return out;
}

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
const time = (ms: number) => new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

function Request({ h, conditions, rule, phase, past }: { h: Shown; conditions: string[]; rule: string; phase: Phase; past: boolean }) {
  const x = h.example;
  const [copied, setCopied] = useState(false);
  const texts = (x.why ?? []).flatMap((y) => y.text ?? []);
  const json = lineOf(x.line, texts);
  const says = { yes: 'Matched', no: 'Not matched', unknown: "Can't tell" };
  return (
    <li className="flex flex-col gap-2 border-t border-line pt-4">
      <p className="wrap-anywhere">
        <span className="text-muted">{past ? dateTime.format(x.at) : time(x.at)}</span> <span className="font-mono font-medium text-heading">{text(x.line['http.request.method'])} {escaped(text(x.line['url.path']))}</span>{' '}
        <span className="text-body">
          {text(x.line['client.geo.country_iso_code'])} {text(x.line['client.address'])}
        </span>
      </p>
      <p className="max-w-prose text-body">{outcome(x, rule, phase, past).join(' ')}</p>
      {(x.why ?? []).map((y, i) => (
        <div key={i} className="flex flex-col gap-1 text-body">
          <p className="max-w-prose wrap-anywhere">
            <span className="font-medium text-heading">{says[y.says]}:</span> {conditions[y.condition]}
            {y.pattern && !conditions[y.condition]?.includes(y.pattern) && <> (<code>{y.pattern}</code>)</>}. {y.hidden && 'The value is not shown, because the log does not hold it.'}
            {y.says === 'unknown' && (past ? !y.hidden && 'The log line does not hold what this reads.' : x.live ? 'The live rules checked this. The value is not kept.' : !y.hidden && 'The value is not kept for a test.')}
          </p>
          {/* Text the line does not hold as it is, such as a decoded query. */}
          {y.text && !json.marked.has(y.text) && (
            <p className="font-mono wrap-anywhere">
              <span className="font-sans text-muted">As the rule reads it:</span> <Cut t={y.text} />
            </p>
          )}
        </div>
      ))}
      <pre aria-label="Request as logged" className="overflow-x-auto rounded-xs bg-soft p-3 text-xs whitespace-pre-wrap wrap-anywhere">{json.node}</pre>
      <div className="flex items-center gap-3">
        <Button onClick={() => void navigator.clipboard.writeText(JSON.stringify(x.line)).then(() => setCopied(true))}>Copy</Button>
        <span role="status" className="text-body">{copied && 'Copied.'}</span>
        {h.edge && <span className="text-muted">Edge {h.edge}</span>}
      </div>
    </li>
  );
}

// Underlined as well as coloured, so the mark does not depend on colour.
const Mark = ({ children }: { children: ReactNode }) => <mark className="bg-warning-wash font-bold text-warning underline">{children}</mark>;

function Cut({ t }: { t: Text }) {
  return (
    <>
      {t.skipped ? `… ${plural(t.skipped, 'byte')} before … ` : ''}
      {t.before}
      {t.match && <Mark>{t.match}</Mark>}
      {t.after}
      {t.dropped ? ` … ${plural(t.dropped, 'more byte')}` : ''}
    </>
  );
}

// Characters that show nothing or change the direction of text are escapes in
// the line admin sends. Parsing it made them real again.
const escaped = (s: string) => s.replace(/[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/gu, (c) => (c === '\n' ? c : [...Array(c.length).keys()].map((i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, '0')}`).join('')));

// lineOf prints an access line one attribute to a row, with the parts the
// conditions matched marked. marked holds the texts it could place.
function lineOf(line: JsonObject, texts: Text[]) {
  const marked = new Set<Text>();
  const rows = Object.entries(line);
  const quote = (s: string) => s.replaceAll('"', '\\"');
  const node = rows.map(([k, v], i) => {
    const value = escaped(JSON.stringify(v));
    const at: [number, number][] = [];
    for (const t of texts) {
      if (t.attr !== k) continue;
      if (!t.match) {
        if (t.same) marked.add(t);
        continue;
      }
      const m = quote(t.match);
      const lead = `${t.skipped ? '' : '"'}${quote(t.before)}`;
      const found = value.indexOf(t.same ? lead + m : m);
      // A backslash is written in two ways, so the place may not be found. The
      // text is then shown apart: another place would be a wrong answer.
      if (t.same && (t.skipped ? value.lastIndexOf(lead + m) !== found : found > 0)) continue;
      const from = t.same && found >= 0 ? found + lead.length : found;
      if (from < 0) continue;
      at.push([from, from + m.length]);
      if (t.same) marked.add(t);
    }
    at.sort((a, b) => a[0] - b[0]);
    const parts: ReactNode[] = [];
    let done = 0;
    for (const [from, to] of at) {
      if (from < done) continue;
      parts.push(value.slice(done, from), <Mark key={from}>{value.slice(from, to)}</Mark>);
      done = to;
    }
    return (
      <span key={k}>
        {i === 0 ? '{\n' : ''}  {escaped(JSON.stringify(k))}: {parts}
        {value.slice(done)}
        {i < rows.length - 1 ? ',\n' : '\n}'}
      </span>
    );
  });
  return { node, marked };
}
