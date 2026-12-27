import { type ReactNode, useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api, type Config, type Phase, type Rule, useCan } from '../api';
import { Button, Card, ErrorBox, Notice, plural, when } from '../ui';
import { count } from './Fleet';
import { AsNew, type Class, type Counts, Effects, type Example, Requests, useVersion } from './LiveTest';

interface Figure {
  lines: number;
  about: number;
  low: number;
  high: number;
}

interface Log {
  from: string;
  to: string;
  oldest?: string;
  lines: number;
  narrowed: boolean;
  could?: number;
  problem?: string;
  partial: boolean;
  check: 'complete' | 'too_few' | 'incomplete' | 'no_allowed' | 'too_many' | 'mixed' | 'unchecked';
  logged: Figure;
  counted: number;
  sampled: boolean;
  rate?: number;
  blocked?: [number, number];
}

interface Answer {
  conditions: string[];
  checked: number;
  early: number;
  no_query: number;
  unusable: number;
  too_long: number;
  counts: Counts;
  examples: Example[];
  log?: Log;
  estimates?: Partial<Record<string, Figure>>;
}

interface Result extends Answer {
  id: number;
  // version is what was checked, to tell when what is on screen moved on.
  rule: string;
  version: string;
}

const kinds: Class[] = ['change', 'match', 'no_match', 'unknown'];
// Admin keeps this many of each kind.
const keeps: Record<Class, number> = { change: 100, match: 100, no_match: 25, unknown: 25 };

const ranges: [number, string][] = [
  [1, 'Last hour'],
  [24, 'Last 24 hours'],
  [72, 'Last 3 days'],
  [168, 'Last 7 days'],
];

type Asked = { lines: string } | { hours: number } | { from: string; to: string };

// PastRequests checks the rule on screen on requests that are over: from the
// logs in Datadog where admin can read them, or on lines a person pastes. rule
// is undefined while the one on screen has a problem or is being checked.
export function PastRequests({ config, phase, rule, isNew }: { config: Config | undefined; phase: Phase; rule: Rule | undefined; isNew: boolean }) {
  const has = useCan();
  const can = has('config.publish') && has('stats.read');
  const sources = useQuery({ queryKey: ['past-requests'], queryFn: () => api<{ missing: string[] }>('GET', '/api/past-requests'), enabled: can, staleTime: Infinity });
  const [lines, setLines] = useState('');
  const [hours, setHours] = useState(24);
  const [busy, setBusy] = useState<AbortController>();
  const [error, setError] = useState<unknown>();
  const [result, setResult] = useState<Result>();
  const running = useRef<AbortController>(undefined);
  const version = useVersion(config, rule);
  useEffect(() => () => running.current?.abort(), []);

  const check = async (asked: Asked) => {
    if (!config || !rule || !version) return;
    const stop = new AbortController();
    running.current = stop;
    setBusy(stop);
    setError(undefined);
    setResult(undefined);
    try {
      const a = await api<Answer>('POST', '/api/past-requests', { config, phase, rule: rule.id, ...asked }, {}, stop.signal);
      if (!stop.signal.aborted) setResult({ ...a, id: Date.now(), rule: rule.id, version });
    } catch (e) {
      if (!stop.signal.aborted) setError(e);
    }
    setBusy(undefined);
  };

  // The live test says who can.
  if (!can) return null;
  const missing = sources.data?.missing;
  const datadog = missing?.length === 0;
  const wait = !rule && <span className="text-body">Fix or finish the rule to check it.</span>;
  const paste = (
    <div className="flex flex-col gap-3">
      <label className="flex flex-col gap-1">
        <span className="font-medium text-heading">Access log lines</span>
        <span className="max-w-prose text-body">Paste up to 100 lines as the edge wrote them, each on a line of its own.</span>
        <textarea className="max-w-full font-mono" rows={4} spellCheck={false} placeholder='{"time":"…","msg":"access","http.request.method":"GET",…}' value={lines} onChange={(e) => setLines(e.target.value)} />
      </label>
      <div className="flex flex-wrap items-center gap-3">
        <Button disabled={!!busy || !rule || !lines.trim()} onClick={() => void check({ lines })}>
          Check these lines
        </Button>
        {!datadog && wait}
      </div>
    </div>
  );
  return (
    <Card title="Past requests" region info="Runs this rule on requests from the access log and shows which ones match. It changes nothing and needs no publish. The lines are not saved.">
      <div className="flex flex-col gap-4 text-sm">
        {datadog ? (
          <>
            <div className="flex flex-wrap items-end gap-3">
              <label className="flex flex-col gap-1">
                <span className="font-medium text-heading">Requests in Datadog</span>
                <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                  {ranges.map(([h, label]) => (
                    <option key={h} value={h}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>
              <Button disabled={!!busy || !rule} onClick={() => void check({ hours })}>
                Check past requests
              </Button>
              {wait}
            </div>
            <details>
              <summary className="cursor-pointer font-medium text-heading">Paste log lines instead</summary>
              <div className="mt-3">{paste}</div>
            </details>
          </>
        ) : (
          <>
            {paste}
            {missing && <p className="max-w-prose text-body">To check whole days instead, admin can read the edges' logs in Datadog. Not set: {missing.join(', ')}.</p>}
          </>
        )}
        {busy && (
          <div className="flex flex-wrap items-center gap-3">
            <p role="status" className="text-body">Checking. This can take 30 seconds.</p>
            <Button onClick={() => busy.abort()}>Cancel</Button>
          </div>
        )}
        <ErrorBox error={error} />
        {result && isNew && <AsNew />}
        {result && <Results key={result.id} r={result} phase={phase} moved={!!rule && version !== result.version} older={busy || !rule ? undefined : (from, to) => void check({ from, to })} />}
      </div>
    </Card>
  );
}

function Results({ r, phase, moved, older }: { r: Result; phase: Phase; moved: boolean; older: ((from: string, to: string) => void) | undefined }) {
  const n = (k: string) => r.counts[k] ?? 0;
  const log = r.log;
  const least = !!log && (log.partial || ['incomplete', 'no_allowed', 'mixed'].includes(log.check) || (log.sampled && !r.estimates));
  const say = (k: string) => {
    const f = r.estimates?.[k];
    if (f && f.low < f.high) return `About ${count(f.about)} (${count(f.low)} to ${count(f.high)}), from ${plural(f.lines, 'line')},`;
    // Some may be other edges' requests, so not even the least is known.
    if (log?.check === 'too_many') return plural(n(k), 'line');
    return `${least ? 'At least ' : ''}${count(n(k))}`;
  };
  const examples = Object.fromEntries(kinds.map((k) => [k, r.examples.flatMap((example, i) => (example.class === k ? [{ key: String(i), example }] : []))])) as Record<Class, { key: string; example: Example }[]>;
  const order = log ? 'newest first' : 'in the order you pasted them';
  return (
    <>
      {moved && <p className="text-body">The rule or a value list has changed since. These results are for the rule as it was.</p>}
      {log?.problem && <Notice tone="amber">{log.problem} {log.lines > 0 && 'What was read until then is below.'}</Notice>}
      <div className="flex max-w-prose flex-col gap-2 text-body">
        {(!log || log.lines > 0 || !log.problem) && (
          <p role="status" className="text-base font-medium text-heading">
            {plural(r.checked, 'line was', 'lines were')} checked{log && `, from ${when(log.oldest ?? log.from)} to ${when(log.to)}`}.
          </p>
        )}
        {log && <Worth log={log} />}
        {r.unusable > 0 && <p>{plural(r.unusable, 'line is not an access log line', 'lines are not access log lines')}, so {r.unusable === 1 ? 'it was' : 'they were'} left out.</p>}
        {r.early > 0 && <p>{plural(r.early, 'request was', 'requests were')} refused before any rule ran, for example for an unusable path.</p>}
        {r.no_query > 0 && <p>{plural(r.no_query, 'line leaves', 'lines leave')} out the query string, as older edges did. Where the rule depends on it, the answer is “Can't tell”, unless the line already shows whether this same rule matched.</p>}
        {r.checked > 0 && <Effects n={n} phase={phase} live={false} past say={say} />}
        {log && n('matched') === 0 && (log.lines > 0 || !log.problem) && <Nothing r={r} log={log} />}
      </div>
      {log?.oldest && older && (
        <div>
          <Button onClick={() => older(log.from, log.oldest!)}>Check the lines before {when(log.oldest)}</Button>
        </div>
      )}
      {r.checked > 0 && (
        <Requests examples={examples} conditions={r.conditions} rule={r.rule} phase={phase} live={false} past tooLong={r.too_long} about={(k, kind) => (k === 1 ? `The only one of this kind.${log ? ' The JSON is what Datadog returned.' : ''}` : `The ${k === keeps[kind] ? `first ${k}` : k} of this kind, ${order}.${log ? ' The JSON is what Datadog returned.' : ''}`)} />
      )}
    </>
  );
}

const oneIn = (rate: number) => `1 in ${count(Math.round(1 / rate))}`;

// Worth says what was left out of the check, and whether the log holds what the
// edges counted.
function Worth({ log }: { log: Log }) {
  const c = log.counted;
  const got = log.rate ? `about ${count(log.logged.about)}` : count(log.logged.about);
  const share = `The edges log ${oneIn(log.rate ?? 1)} allowed requests, so the numbers below are ${log.partial ? 'the least there were' : 'estimates'}.`;
  const words: Record<Log['check'], ReactNode> = {
    complete: log.rate ? `${share} The log agrees with what the edges counted.` : log.partial ? `The log holds ${got} of the ${count(c)} requests that went through, but not all of them may have been read.` : log.logged.about >= c ? `The log holds all ${count(c)} requests that went through.` : `The log holds ${got} of the ${count(c)} requests that went through.`,
    too_few: `${share} There are too few lines to tell whether the log is complete.`,
    incomplete: `Requests are missing from the log: ${count(c)} went through, and it accounts for ${got}. So the numbers below are the least there were.`,
    no_allowed: `Allowed requests are not in the log: ${count(c)} went through, and it accounts for ${got}. So this can't show whether visitors would be blocked. Use the live test.`,
    too_many: `The log accounts for ${got} requests that went through, and the edges counted ${count(c)}. DATADOG_EDGE_LOGS_QUERY may also find the logs of other edges.`,
    mixed: 'The edges logged allowed requests at different rates, so how many requests these lines stand for is not known.',
    unchecked: `${log.sampled ? 'The edges log only a share of allowed requests, so the numbers below are the least there were. ' : ''}Whether the log is complete could not be checked.`,
  };
  return (
    <>
      {log.partial && <p>Datadog says its answer is incomplete, so lines may be missing.</p>}
      {log.narrowed && <p>Only lines this rule could match were read, by host, method, country, path or having a query string.</p>}
      {log.oldest && <p>{log.could ? `${count(log.could)} lines could match. The newest ${count(log.lines)} were read.` : 'Older lines were not read.'}</p>}
      {(log.lines > 0 || !log.problem) && <p>{words[log.check]}</p>}
      {log.blocked && log.blocked[1] - log.blocked[0] > Math.max(2, log.blocked[1] / 10) && <p>This rule refused {count(log.blocked[1])} requests, and the log holds {count(log.blocked[0])} of them.</p>}
    </>
  );
}

// Nothing says how much "no match" is worth.
function Nothing({ r, log }: { r: Result; log: Log }) {
  const unseen = r.estimates?.['matched'];
  if (log.lines === 0 && log.check === 'no_allowed') return null;
  const none = (r.counts['unknown'] ?? 0) > 0 ? "None of these lines is known to match, but some can't be told" : 'None of these lines match';
  if (log.partial || (log.sampled && !unseen) || !['complete', 'too_few'].includes(log.check)) return <p>{none}. That does not show that no request did.</p>;
  if (unseen && unseen.high > 0) return <p>{none}. Up to about {count(unseen.high)} such requests could have gone through without a line.</p>;
  return <p>{none}.</p>;
}
