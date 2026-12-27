import { Fragment, type ReactNode } from 'react';
import type { JsonObject, Phase, Schema } from './api';
import { useSchema } from './pages/Sections';
import { say, sizeUnits } from './RuleForms';
import { plural, when, who } from './ui';

// Shows what a rule does to a request, read from the rule the editor holds.
// It walks the stored expression AST for labels only. It never parses or
// checks expression text, and a shape it does not know is not guessed at.
// The JSON editor passes on any value that parses, right or not, so nothing
// here may throw on one: that would replace the editor and lose the edits.

type Tone = 'plain' | 'stop' | 'go' | 'log';
// Colour backs up the words in each box; it never carries the meaning.
const tones: Record<Tone, string> = { plain: 'bg-panel text-body shadow-field', stop: 'bg-danger-wash text-danger', go: 'bg-success-wash text-success', log: 'bg-warning-wash text-warning' };

const C = ({ children }: { children: ReactNode }) => <code className="break-all text-heading">{children}</code>;

function Box({ tone = 'plain', title, children }: { tone?: Tone; title?: string; children?: ReactNode }) {
  return (
    <div className={`flex flex-col gap-1 rounded-control p-3 text-sm ${tones[tone]}`}>
      {title && <p className={`font-medium ${tone === 'plain' ? 'text-heading' : ''}`}>{title}</p>}
      {children}
    </div>
  );
}

const str = (v: unknown) => (typeof v === 'string' && v !== '' ? v : undefined);
const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
const joined = (names: string[]) => names.map((n, i) => <Fragment key={i}>{i > 0 && ', '}<C>{n}</C></Fragment>);

// Go duration strings such as "1h30m0s" read as "1 hour 30 minutes". Anything
// else shows as written.
const durationWords: Record<string, string> = { h: 'hour', m: 'minute', s: 'second', ms: 'millisecond' };
function dur(v: unknown): string {
  if (typeof v !== 'string') return '';
  const parts = [...v.matchAll(/(\d+(?:\.\d+)?)(ms|h|m|s)/g)];
  if (parts.length === 0 || parts.map((p) => p[0]).join('') !== v) return v;
  const hours = Number(parts[0]![1]);
  if (parts[0]![2] === 'h' && hours > 24 && hours % 24 === 0 && parts.slice(1).every((p) => Number(p[1]) === 0)) return plural(hours / 24, 'day');
  const shown = parts.filter((p) => Number(p[1]) > 0).map((p) => plural(Number(p[1]), durationWords[p[2]!]!));
  return shown.length ? shown.join(' ') : v;
}

const bytes = (n: number) => {
  const [, label, size] = sizeUnits.find(([, , s]) => n % s === 0) ?? ['', 'bytes', 1];
  return `${n / size} ${label}`;
};

const word = (k: string) => (Object.hasOwn(say, k) ? say[k]! : k);

// "body_form:user.login" reads "Body form field user.login".
function part(p: string) {
  const i = p.indexOf(':');
  const kind = i < 0 ? p : p.slice(0, i);
  return `${word(kind)}${i < 0 ? '' : ` ${p.slice(i + 1)}`}`;
}

// value is undefined for a shape the stored AST should not hold.
function value(v: unknown, none: boolean): ReactNode | undefined {
  if (none) return '';
  if (typeof v === 'string' && v !== '') return <C>{v}</C>;
  if (typeof v === 'number' || typeof v === 'boolean') return <C>{String(v)}</C>;
  if (Array.isArray(v)) return v.length > 0 && v.every((x) => typeof x === 'string') ? joined(v) : undefined;
  const list = typeof v === 'object' && v !== null ? (v as { list?: unknown }).list : undefined;
  return typeof list === 'string' ? <>the value list <C>{list}</C></> : undefined;
}

const heads = { and: 'All of these', or: 'Any of these' };
const notHeads = { and: 'Not all of these', or: 'None of these' };

function tree(n: unknown, s: Schema | undefined): ReactNode | undefined {
  if (typeof n !== 'object' || n === null) return undefined;
  const x = n as Record<string, unknown>;
  if (typeof x.field === 'string') {
    if (typeof x.operator !== 'string') return undefined;
    const op = s?.operators.find((o) => o.name === x.operator);
    const v = value(x.value, !!op?.no_value);
    if (v === undefined) return undefined;
    const key = str(x.key);
    return (
      <>
        {s?.fields.find((f) => f.name === x.field)?.label ?? x.field} {key && <C>{key}</C>} {op?.label ?? x.operator} {v}
      </>
    );
  }
  const combinator = x.combinator;
  if ((combinator !== 'and' && combinator !== 'or') || !Array.isArray(x.rules) || x.rules.length === 0) return undefined;
  const kids = x.rules.map((r) => tree(r, s));
  if (kids.includes(undefined)) return undefined;
  const not = x.not === true;
  if (kids.length === 1) return not ? <>Not: {kids[0]}</> : kids[0];
  return (
    <>
      <span className="font-medium text-heading">{(not ? notHeads : heads)[combinator]}</span>
      <ul className="mt-1 flex flex-col gap-1 border-l border-line pl-3">
        {kids.map((k, i) => (
          <li key={i}>{k}</li>
        ))}
      </ul>
    </>
  );
}

const isEvery = (e: unknown) => typeof e === 'object' && e !== null && (e as { combinator?: unknown }).combinator === 'and' && !(e as { not?: unknown }).not && Array.isArray((e as { rules?: unknown }).rules) && (e as { rules: unknown[] }).rules.length === 0;

// A step is one box on the main path. A decision also has an exit: where a
// request leaves the path, drawn beside the box, or under it on a phone.
interface Step {
  node: ReactNode;
  exit?: { when: string; tone: Tone; text: string };
}

// Parts every request has.
const always = ['ip', 'constant', 'host', 'method', 'path'];

// Steps follow the edge's order: the value a distinct rule counts and the key
// are read, only then do replaced rules stand down, a penalty already running
// is read from the edge's own copy, then Valkey counts and the limit decides.
function rateLimitSteps(r: JsonObject): Step[] {
  const algo = str(r.algorithm);
  const distinct = algo === 'distinct';
  const counted = strs(r.count_statuses);
  const block = r.action === 'block';
  const key = strs(r.key);
  const replaces = strs(r.replaces);
  const penalty = str(r.penalty);
  const out: Step[] = [];
  if (distinct) {
    const of = str(r.distinct_of);
    out.push({
      node: <Box title="Counts different values of">{of ? part(of) : 'a value that is not set yet'}.</Box>,
      ...(of && !always.includes(of) ? { exit: { when: 'The value is missing', tone: 'plain', text: 'This rule skips the request, uncounted' } } : {}),
    });
  }

  const canMiss = key.some((k) => !always.includes(k));
  const missing = canMiss ? r.on_missing_key : undefined;
  out.push({
    node: (
      <Box title={key.length > 1 ? 'Counted separately for each combination of' : 'Counted separately for each'}>
        <ul className="list-inside list-disc">
          {key.map((k) => (
            <li key={k}>{part(k)}</li>
          ))}
        </ul>
        {missing === 'fallback_ip' && <p>If a part is missing from the request, it is counted per client IP instead.</p>}
      </Box>
    ),
    ...(missing === 'skip' ? { exit: { when: 'A part is missing', tone: 'plain', text: 'This rule skips the request, uncounted' } } : {}),
    // A log only rule has nothing to count without its key, so it lets the request go on.
    ...(missing === 'reject' ? { exit: { when: 'A part is missing', tone: block ? 'stop' : 'plain', text: block ? 'Blocked: answers 400' : 'Not counted; the request goes on' } } : {}),
  });
  if (replaces.length > 0) out.push({ node: <Box title="Other rules stand down">Rules for every host that stand down for these requests: {joined(replaces)}.</Box> });
  if (penalty && block) {
    out.push({
      node: <Box title="Already in a penalty?">A client that went over the limit stays blocked for {dur(penalty)}. The edge checks its own copy first, so this costs no Valkey call.</Box>,
      exit: { when: 'Yes', tone: 'stop', text: 'Blocked: answers 429 until the penalty ends' },
    });
  }
  if (counted.length > 0) {
    out.push({
      node: (
        <Box title="Counts the upstream's answers, not requests">
          Only answers with status {joined(counted)}. Each edge counts in its own memory, so a client spread over several edges can get more answers before every edge blocks it.
        </Box>
      ),
    });
  } else if (r.fail_mode === 'local') {
    out.push({ node: <Box title="Counted in Valkey">If Valkey does not answer, each edge counts on its own, with the limit split across edges.</Box> });
  } else {
    // A log only rule never answers 503, so closed behaves as open for it.
    const closed = r.fail_mode === 'closed' && block;
    out.push({
      node: <Box title="Does Valkey answer?">Valkey holds the shared count for every edge.</Box>,
      exit: { when: 'No', tone: closed ? 'stop' : 'go', text: closed ? 'Answers 503' : 'Goes on, uncounted' },
    });
  }

  const burst = typeof r.burst === 'number' ? ` Room for a burst of ${r.burst.toLocaleString()}.` : '';
  const limit = typeof r.limit === 'number' ? r.limit.toLocaleString() : 'no limit set';
  const over = block
    ? `Blocked: answers 429${counted.length > 0 ? ' to later requests' : ''}${penalty ? `, then stays blocked for ${dur(penalty)}` : ''}${distinct ? ' until the period ends' : ''}`
    : 'Logged as over the limit; the request goes on';
  out.push({
    node: (
      <Box title="Is it over the limit?">
        {limit} {distinct ? 'different values' : 'requests'} every {dur(r.period) || 'period not set'}.
        {algo && ` ${word(algo).split(':')[0]}.`}
        {burst}
      </Box>
    ),
    exit: { when: 'Yes', tone: block ? 'stop' : 'log', text: over },
  });
  out.push({ node: <Box tone="go" title="Not limited by this rule">Other rules still run.</Box> });
  return out;
}

function settingLines(s: JsonObject): string[] {
  const lines: string[] = [];
  const auth = s.auth as { mode?: string; accepted?: unknown } | undefined;
  const accepted = strs(auth?.accepted);
  if (auth?.mode === 'none') lines.push('No token needed');
  if (auth?.mode === 'optional' || auth?.mode === 'required') {
    const from = accepted.length > 0 ? `issuers ${accepted.join(', ')}` : 'the default issuers';
    lines.push(auth.mode === 'required' ? `Requires a valid token from ${from}; answers 401 without one` : `Checks a token from ${from} if one is sent; a token that fails gets 401`);
  }
  if (typeof s.cors_policy === 'string') lines.push(s.cors_policy === '' ? 'CORS is off' : `CORS policy ${s.cors_policy}`);
  if (typeof s.locale === 'boolean') lines.push(`Locale detection ${s.locale ? 'on' : 'off'}`);
  for (const [kind, name] of Object.entries((s.responses ?? {}) as JsonObject)) lines.push(`Answers ${kind.replaceAll('_', ' ')} with the template ${str(name) ?? '?'}`);
  if (typeof s.body_limit === 'number') lines.push(`Largest request body: ${bytes(s.body_limit)}`);
  if (str(s.upstream_timeout)) lines.push(`Waits up to ${dur(s.upstream_timeout)} for the upstream to start answering`);
  if (typeof s.ratelimit_headers === 'boolean') lines.push(s.ratelimit_headers ? 'Sends RateLimit headers' : 'Does not send RateLimit headers');
  return lines;
}

function accessSteps(r: JsonObject): Step[] {
  const s = (typeof r.settings === 'object' && r.settings !== null ? r.settings : {}) as JsonObject;
  const lines = settingLines(s);
  const out: Step[] = [];
  if (lines.length > 0) {
    out.push({
      node: (
        <Box title="Sets for this request">
          <ul className="list-inside list-disc">
            {lines.map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
        </Box>
      ),
    });
  }
  const ban = str(s.ban);
  if (s.allow === true) {
    out.push({ node: <Box tone="go" title="Let through">Every block, ban, rate limit and token requirement is skipped. A token the request sends is still checked.</Box> });
  } else if (s.block === 'block') {
    out.push({ node: <Box tone="stop" title="Blocked: answers 403">{ban && <p>And this client IP is refused on every edge for {dur(ban)}. An IPv6 client is banned with its /64 network. A person can change or lift the ban under Banned IPs.</p>}</Box> });
  } else if (s.block === 'log') {
    out.push({ node: <Box tone="log" title="Logged as a block; the request goes on" /> });
  } else {
    out.push({ node: <Box tone="go" title="Goes on" /> });
  }
  return out;
}

function headerLine(o: JsonObject): ReactNode {
  const names = strs(o.names);
  switch (o.op) {
    case 'set':
      return <>Set header <C>{str(o.name) ?? '?'}</C> to <C>{str(o.value) ?? ''}</C></>;
    case 'append':
      return <>Add <C>{str(o.value) ?? ''}</C> to header <C>{str(o.name) ?? '?'}</C></>;
    case 'remove':
      return <>Remove header <C>{str(o.name) ?? '?'}</C></>;
    case 'copy':
      return <>Copy header <C>{str(o.from) ?? '?'}</C> to <C>{str(o.to) ?? '?'}</C></>;
    case 'rename':
      return <>Rename header <C>{str(o.from) ?? '?'}</C> to <C>{str(o.to) ?? '?'}</C></>;
    case 'forward':
      if (o.mode === 'allowlist') return <>Forward only these headers: {joined(names)}</>;
      if (o.mode === 'denylist') return <>Forward all headers except: {joined(names)}</>;
      return <>Forward all headers</>;
    default:
      return <>{word(str(o.op) ?? '?')}</>;
  }
}

function headerSteps(r: JsonObject): Step[] {
  const ops = (Array.isArray(r.ops) ? r.ops : []).filter((o): o is JsonObject => typeof o === 'object' && o !== null);
  return [
    {
      node: (
        <Box title="Header changes, in this order">
          {ops.length === 0 ? (
            <p>None yet.</p>
          ) : (
            <ol className="list-inside list-decimal">
              {ops.map((o, i) => (
                <li key={i}>{headerLine(o)}</li>
              ))}
            </ol>
          )}
        </Box>
      ),
    },
    { node: <Box tone="go" title="Request goes upstream with these headers" /> },
  ];
}

const notes: Record<Phase, string> = {
  rate_limit: 'Rules that match every request and list no hosts are always checked. For the other rules, at most 5 matching rules are checked per request, in rule order, rules that block first.',
  config: 'Later matching access rules overwrite the same setting. Rules for one host run after rules for every host.',
  request_headers: 'Later matching header rules apply after this one. Rules for one host run after rules for every host.',
};

// What each kill switch overrides, for the rules it touches.
function killed(phase: Phase, rule: JsonObject, kill: Kill | undefined): string[] {
  const s = (typeof rule.settings === 'object' && rule.settings !== null ? rule.settings : {}) as JsonObject;
  const out: string[] = [];
  if (phase === 'rate_limit' && kill?.rate_limit && rule.action === 'block') out.push('The rate limiting kill switch is on in this draft, so this rule only logs: it blocks nothing.');
  if (phase === 'config' && kill?.block && s.block === 'block') out.push('The block kill switch is on in this draft, so this block is only logged.');
  if (phase === 'config' && kill?.auth && typeof s.auth === 'object' && s.auth !== null) out.push('The token kill switch is on in this draft, so no token is checked.');
  return out;
}

interface Kill {
  rate_limit: boolean;
  auth: boolean;
  block?: boolean | undefined;
}

// why without at is a reason still being typed. kill is the draft's kill
// switch, which overrides what the rule says.
export function RuleDiagram({ phase, rule, why, kill }: { phase: Phase; rule: JsonObject; why?: { text: string; by: string; at?: string } | undefined; kill?: Kill | undefined }) {
  const overrides = killed(phase, rule, kill);
  const schema = useSchema().data;
  const hosts = strs(rule.hosts);
  const every = isEvery(rule.expression);
  const conditions = every ? undefined : tree(rule.expression, schema);
  const expires = str(rule.expires_at);
  const after = phase === 'rate_limit' ? rateLimitSteps(rule) : phase === 'config' ? accessSteps(rule) : headerSteps(rule);
  const steps: Step[] = [
    { node: <Box title="A request arrives">{hosts.length > 0 ? <p>Host is {joined(hosts)}</p> : <p>Any host</p>}</Box> },
    {
      node: (
        <Box title="Does the request match?">
          {every ? <p>Every request.</p> : conditions ? <div>{conditions}</div> : <p>Conditions: see the expression preview below.</p>}
        </Box>
      ),
      ...(every && hosts.length === 0 ? {} : { exit: { when: hosts.length > 0 ? 'No, or another host' : 'No', tone: 'plain', text: 'This rule does nothing to the request' } }),
    },
    ...after,
  ];
  // The path goes on the other way from the exit before it.
  const via = (prev: Step | undefined) => (!prev?.exit ? undefined : prev.exit.when === 'Yes' ? 'No' : prev.exit.when.startsWith('No') ? 'Yes' : 'Otherwise');
  return (
    <figure className="min-w-0">
      <figcaption className="mb-3 font-medium text-heading">What this rule does</figcaption>
      {overrides.map((t) => (
        <p key={t} role="note" className="mb-3 rounded-control bg-warning-wash p-3 text-sm text-warning">
          {t}
        </p>
      ))}
      {/* The reason is about the rule, not a step a request takes, so it sits above the flow. */}
      {why && (
        <div className="mb-3">
          <Box title="Why">
            <p className="whitespace-pre-wrap">{why.text}</p>
            <p className="text-muted">{why.at ? `By ${who(why.by)}, ${when(why.at)}` : 'Not saved yet. It goes with this change.'}</p>
          </Box>
        </div>
      )}
      <ol className="flex flex-col gap-2">
        {steps.map((s, i) => (
          <li key={i} className="flex flex-col gap-1">
            {i > 0 && (
              <p className="eyebrow pl-3 text-muted">
                <span aria-hidden="true">↓ </span>
                {via(steps[i - 1])}
              </p>
            )}
            {/* A fixed exit column keeps every box on the main path the same width. */}
            <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,14rem)] sm:items-center">
              {s.node}
              {s.exit && (
                <div className="flex flex-col gap-1 max-sm:pl-6">
                  <p className="eyebrow text-muted">
                    <span aria-hidden="true">
                      <span className="sm:hidden">↳ </span>
                      <span className="max-sm:hidden">→ </span>
                    </span>
                    {s.exit.when}
                  </p>
                  <Box tone={s.exit.tone} title={s.exit.text} />
                </div>
              )}
            </div>
          </li>
        ))}
      </ol>
      {expires && !Number.isNaN(Date.parse(expires)) && <p className="mt-3 text-sm text-body">Runs until {when(expires)}; after that the edge skips it.</p>}
      <p className="mt-2 text-sm text-body">{notes[phase]}</p>
    </figure>
  );
}
