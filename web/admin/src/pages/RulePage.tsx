import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { type ReactNode, useContext, useState } from 'react';
import { api, type Config, Problem, type Rule, useCan } from '../api';
import { useDraft } from '../draft';
import { phaseOf, rulesOf } from '../phases';
import { Link, useLeaveGuard } from '../router';
import { Badge, Button, CanWrite, Card, ErrorBox, Input, Notice, useNow, when, who } from '../ui';
import { clock, count, type Range, RangePicker, ruleCounts, Spark, sum, useRange } from './Fleet';
import { anomaliesQuery, label, stateWords } from './Notifications';
import type { RouteStats } from './Routes';
import { useLatestReason } from './Versions';

// The parts of a rule's page that say what the rule is, for a person who has
// never seen it. Admin words the rule; nothing here reads its condition.

type PhaseKey = NonNullable<ReturnType<typeof phaseOf>>['key'];

interface Condition {
  text: string;
  list?: string;
  values?: string[];
  notes?: string[];
  rules?: Condition[];
}

interface Described {
  sentence: string;
  conditions: Condition | null;
  in_sentence: boolean;
  live: boolean;
  live_version?: number;
  canary?: { version: number; percent: number; same: boolean };
}

export interface ListGroup {
  heading: string;
  about: string;
  values: string[];
}

export interface Written<T> {
  body: T;
  updated_by: string;
  updated_at: string;
  revision: number;
}

interface RuleTexts {
  headline: string;
  why: string;
}

interface Texts {
  rules: Record<string, Written<RuleTexts>>;
  lists: Record<string, Written<{ groups: ListGroup[] }>>;
}

// own reads a name people chose: constructor is on every object.
const own = <T,>(m: Record<string, T> | undefined, name: string) => (m && Object.hasOwn(m, name) ? m[name] : undefined);

const textsQuery = { queryKey: ['texts'], queryFn: () => api<Texts>('GET', '/api/texts') };

// useTexts is what people wrote about rules and lists. A rename waiting to be
// saved still shows the old name's, which the save copies.
export function useTexts() {
  const d = useDraft();
  const q = useQuery(textsQuery);
  const was = (kind: 'rule' | 'list', name: string) => d.renamed.find((r) => r.kind === kind && r.to === name)?.from ?? name;
  return {
    error: q.error,
    loaded: !!q.data,
    // renaming: the save copies the old name's texts over the new name's, so
    // one written under either before it would be lost or go to the other.
    renaming: (kind: 'rule' | 'list', name: string) => d.renamed.some((r) => r.kind === kind && (r.from === name || r.to === name)),
    rule: (id: string) => own(q.data?.rules, was('rule', id)),
    list: (name: string) => own(q.data?.lists, was('list', name)),
  };
}

// useSaveTexts saves what a person wrote. When somebody else saved first,
// theirs is what they saved, and saving again replaces it. error is any other
// reason the last save failed.
export function useSaveTexts<K extends 'rules' | 'lists'>(kind: K, name: string, started: number, onSaved: () => void) {
  const qc = useQueryClient();
  const [theirs, setTheirs] = useState<Texts[K][string]>();
  const save = useMutation({
    mutationFn: (body: Texts[K][string]['body']) => api('PUT', `/api/${kind}/${encodeURIComponent(name)}/texts`, { ...body, revision: theirs?.revision ?? started }),
    onSuccess: () => qc.invalidateQueries({ queryKey: textsQuery.queryKey }).then(onSaved),
    onError: async (e) => {
      if (e instanceof Problem && e.status === 409) setTheirs((await qc.fetchQuery({ ...textsQuery, staleTime: 0 }))[kind][name] as Texts[K][string]);
    },
  });
  const error = theirs && save.error instanceof Problem && save.error.status === 409 ? null : save.error;
  return { save, theirs, error };
}

// Theirs offers what somebody else saved while this was being edited.
export function Theirs({ by, onTake }: { by: Written<unknown> | undefined; onTake: () => void }) {
  if (!by) return null;
  return (
    <Notice tone="amber">
      <span className="flex flex-wrap items-center gap-2">
        {who(by.updated_by)} saved another version on {when(by.updated_at)}. Save again to replace it, or <Button onClick={onTake}>use theirs</Button>
      </span>
    </Notice>
  );
}

// useDescribed asks admin to word the rule on screen. rule is undefined while
// it has a problem or is being checked: the last words stay, marked as old.
export function useDescribed(config: Config, key: PhaseKey | undefined, rule: Rule | undefined) {
  const body = { config: { ...config, config_rules: null, rate_limit_rules: null, request_header_rules: null, ...(key && rule ? { [key]: [rule] } : {}) } };
  return useQuery({
    queryKey: ['describe', JSON.stringify(body)],
    queryFn: () => api<Described>('POST', '/api/rules/describe', body),
    enabled: !!key && !!rule,
    placeholderData: keepPreviousData,
    // Another person's publish changes whether the rule is live.
    refetchInterval: 30_000,
  });
}

export function StateBadge({ said }: { said: Described | undefined }) {
  if (!said) return null;
  const { live, live_version: v, canary: c } = said;
  if (c?.same)
    return (
      <Badge tone="amber">
        On trial for {c.percent}% of clients, version {c.version}
      </Badge>
    );
  if (live && c)
    return (
      <Badge tone="amber">
        Live, except for {c.percent}% of clients on trial version {c.version}
      </Badge>
    );
  if (live) return <Badge tone="green">Live</Badge>;
  return <Badge tone="amber">{v ? 'Edited, not live yet' : 'Not live yet'}</Badge>;
}

function Tree({ c }: { c: Condition }) {
  if (!c.rules) return <>{c.text}</>;
  return (
    <>
      {c.text.charAt(0).toUpperCase() + c.text.slice(1)}:
      <ul className="mt-1 flex flex-col gap-1 border-l border-line pl-3">
        {c.rules.map((k, i) => (
          <li key={i}>
            <Tree c={k} />
          </li>
        ))}
      </ul>
    </>
  );
}

// Sentence says what the rule does. A condition too long for one sentence
// follows it in full.
export function Sentence({ q, expires }: { q: ReturnType<typeof useDescribed>; expires: string | undefined }) {
  const now = useNow();
  const said = q.data;
  if (!said) return q.fetchStatus === 'idle' && !q.error ? <p className="text-body">What the rule does shows here in words once it has an ID and no problem.</p> : <ErrorBox error={q.error} />;
  const ended = expires && Date.parse(expires) <= now;
  const lead = ended ? `Stopped on ${when(expires)}. Until then: ` : !said.live && !said.canary?.same ? 'Once published: ' : '';
  return (
    <div className="flex flex-col gap-3">
      {q.isPlaceholderData && <p className="text-sm text-muted">Before your last edit:</p>}
      <p className="max-w-prose text-base text-heading">
        {lead && <span className="text-body">{lead}</span>}
        {said.sentence}
        {expires && !ended && ` It stops on ${when(expires)}.`}
      </p>
      {said.conditions && !said.in_sentence && (
        <div className="max-w-prose text-body">
          <Tree c={said.conditions} />
        </div>
      )}
      {!said.live && said.live_version && (
        <p className="text-sm text-body">
          The live rule is different. See it in{' '}
          <Link to={`/versions/${said.live_version}`} className="font-medium text-heading underline">
            version {said.live_version}
          </Link>
          .
        </p>
      )}
    </div>
  );
}

const leaves = (c: Condition): Condition[] => (c.rules ? c.rules.flatMap(leaves) : [c]);

type Lists = Record<string, { values: string[] }>;

// grouped sorts a list's entries under what people wrote about them. An entry
// no longer in the list is dropped.
function grouped(values: string[], groups: ListGroup[] | undefined) {
  const has = new Set(values);
  const kept = (groups ?? []).map((g) => ({ ...g, values: g.values.filter((v) => has.has(v)) })).filter((g) => g.values.length > 0);
  const said = new Set(kept.flatMap((g) => g.values));
  return { groups: kept, rest: values.filter((v) => !said.has(v)) };
}

const listPage = (name: string) => `/value-lists/${encodeURIComponent(name)}#explained`;

// Covers says in one line what the lists the rule reads are about.
export function Covers({ said, config }: { said: Described | undefined; config: Config }) {
  const t = useTexts();
  const canWrite = useContext(CanWrite);
  const lists = (config.global.lists ?? {}) as Lists;
  const names = [...new Set(said?.conditions ? leaves(said.conditions).flatMap((c) => c.list ?? []) : [])].filter((n) => Object.hasOwn(lists, n));
  if (!t.loaded) return null;
  return names.map((name) => {
    const { groups, rest } = grouped(lists[name]!.values, t.list(name)?.body.groups);
    return (
      <p key={name} className="max-w-prose text-sm text-body">
        {names.length > 1 ? `The list “${name}”` : 'The list'}{' '}
        {groups.length > 0 ? `covers: ${[...groups.map((g) => `${g.heading} (${g.values.length})`), ...(rest.length ? [`not explained yet (${rest.length})`] : [])].join(', ')}.` : 'has no explanation yet.'}{' '}
        {rest.length > 0 && canWrite && (
          <Link to={listPage(name)} className="font-medium text-heading underline">
            Explain {groups.length ? 'the rest' : 'it'}
          </Link>
        )}
      </p>
    );
  });
}

// shownEntries keeps a list of thousands from filling the page.
const shownEntries = 100;

function Entries({ values }: { values: string[] }) {
  return (
    <>
      <ul className="flex flex-wrap gap-2">
        {values.slice(0, shownEntries).map((v) => (
          <li key={v}>
            <code className="rounded-xs bg-soft px-1.5 py-0.5 wrap-anywhere">{v || '(empty text)'}</code>
          </li>
        ))}
      </ul>
      {values.length > shownEntries && <p className="mt-2 text-sm text-body">And {count(values.length - shownEntries)} more.</p>}
    </>
  );
}

function Fold({ title, children }: { title: string; children: ReactNode }) {
  return (
    <details>
      <summary className="cursor-pointer font-medium text-heading">{title}</summary>
      <div className="mt-2 flex flex-col gap-2 pl-4">{children}</div>
    </details>
  );
}

// LooksFor lists the values behind each line that only counts them, and says
// how a line's patterns are compared.
export function LooksFor({ said, config }: { said: Described | undefined; config: Config }) {
  const t = useTexts();
  const lists = (config.global.lists ?? {}) as Lists;
  const lines = said?.conditions ? leaves(said.conditions).filter((c) => c.values || c.notes || (c.list && Object.hasOwn(lists, c.list))) : [];
  if (lines.length === 0) return null;
  return (
    <Card title="What it looks for">
      <ul className="flex flex-col gap-6 text-sm">
        {lines.map((c, i) => {
          const { groups, rest } = grouped(c.values ?? own(lists, c.list ?? '')?.values ?? [], c.list ? t.list(c.list)?.body.groups : undefined);
          return (
            <li key={i} className="flex flex-col gap-3">
              <p className="max-w-prose text-body">
                {c.text.charAt(0).toUpperCase() + c.text.slice(1)}. {c.notes?.join(' ')}
              </p>
              {groups.map((g) => (
                <Fold key={g.heading} title={`${g.heading} (${g.values.length})`}>
                  {g.about && <p className="max-w-prose text-body">{g.about}</p>}
                  <Entries values={g.values} />
                </Fold>
              ))}
              {groups.length === 0 ? rest.length > 0 && <Entries values={rest} /> : rest.length > 0 && <Fold title={`Not explained yet (${rest.length})`}><Entries values={rest} /></Fold>}
              {c.list && (
                <p>
                  <Link to={`/value-lists/${encodeURIComponent(c.list)}`} className="font-medium text-heading underline">
                    Open the list {c.list}
                  </Link>
                </p>
              )}
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

// WhyHere is what a person wrote about the rule. It saves at once, apart from
// the draft, and no edge gets it.
export function WhyHere({ id, live }: { id: string; live: boolean }) {
  const d = useDraft();
  const canWrite = useContext(CanWrite);
  const t = useTexts();
  const latest = useLatestReason(id);
  const [editing, setEditing] = useState(false);
  const text = t.rule(id);
  // The server keeps texts only for a rule that is saved or live.
  const known = !t.renaming('rule', id) && (live || (['config_rules', 'rate_limit_rules', 'request_header_rules'] as const).some((k) => rulesOf(d.draft.config, k).some((r) => r.id === id)));
  if (!t.loaded) return <ErrorBox error={t.error} />;
  return (
    <section aria-label="Why it is here" className="flex flex-col gap-2 border-t border-line pt-4">
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-sm font-medium text-heading">Why it is here</h3>
        {canWrite && !editing && (
          <Button disabled={!known} onClick={() => setEditing(true)}>
            {text ? 'Edit' : 'Add'}
          </Button>
        )}
      </div>
      {editing ? (
        <WhyForm id={id} text={text} onClose={() => setEditing(false)} />
      ) : text?.body.why ? (
        <>
          <p className="max-w-prose whitespace-pre-wrap text-body">{text.body.why}</p>
          <p className="text-sm text-muted">
            {who(text.updated_by)}, {when(text.updated_at)}
          </p>
          {canWrite && !known && <p className="text-body">Save the draft first to change it.</p>}
        </>
      ) : (
        <>
          <p className="text-body">Nobody has written this yet.{canWrite && !known && ' Save the draft first to add it.'}</p>
          {latest && (
            <p className="max-w-prose text-sm text-body">
              Last change: <span className="whitespace-pre-wrap">{latest.text}</span> <span className="text-muted">({who(latest.by)}, {when(latest.at)})</span>
            </p>
          )}
        </>
      )}
    </section>
  );
}

function WhyForm({ id, text, onClose }: { id: string; text: Written<RuleTexts> | undefined; onClose: () => void }) {
  const [start] = useState(text);
  const [body, setBody] = useState<RuleTexts>(start?.body ?? { headline: '', why: '' });
  const { save, theirs, error } = useSaveTexts('rules', id, start?.revision ?? 0, onClose);
  const changed = body.headline !== (start?.body.headline ?? '') || body.why !== (start?.body.why ?? '');
  useLeaveGuard(changed ? 'What you wrote about this rule is not saved. Leave and lose it?' : undefined);
  return (
    <form
      className="flex max-w-xl flex-col gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate(body);
      }}
    >
      <fieldset disabled={save.isPending} className="contents">
        <Input label="In a few words" maxLength={120} placeholder="such as: Stops attack attempts in web addresses" value={body.headline} onChange={(e) => setBody({ ...body, headline: e.target.value })} />
        <label className="flex flex-col gap-1 text-sm">
          <span className="font-medium text-heading">Why it is here</span>
          <textarea rows={4} maxLength={500} placeholder="such as: Scanners try these on every site. We refuse them before they reach the app." value={body.why} onChange={(e) => setBody({ ...body, why: e.target.value })} />
        </label>
        <p className="text-sm text-body">Everyone who can read the policy sees this. It saves now, without a publish.</p>
        {theirs && <Theirs by={theirs} onTake={() => setBody(theirs.body)} />}
      </fieldset>
      <ErrorBox error={error} />
      <div className="flex gap-2">
        <Button type="submit" variant="primary" disabled={!changed || save.isPending}>
          Save
        </Button>
        <Button onClick={onClose}>Cancel</Button>
      </div>
    </form>
  );
}

// did words what a rule did to requests: what it refused or recorded first,
// then what it matched when that says more.
function did(rule: Rule, r: Range, id: string) {
  const c = ruleCounts(r.rows, id);
  const total = sum(r.rows, (x) => x.requests);
  const refused = c.blocked + c.limited;
  const recorded = c.blockLogged + c.limitLogged;
  const limit = rule.limit !== undefined;
  const of = limit ? `of ${count(c.matched)} requests it checked` : `of ${count(total)} requests`;
  const refuses = limit ? rule.action === 'block' : rule.settings?.block === 'block';
  const lines: string[] = [];
  if (refused > 0 || refuses) lines.push(`${count(refused)} refused${limit ? ' over the limit' : ''}, ${of}`);
  if (recorded > 0 || rule.action === 'log' || rule.settings?.block === 'log') lines.push(`${count(recorded)} recorded and let through${lines.length ? '' : `, ${of}`}`);
  // A match another rule refused, or let through, is not in the lines above.
  if (!limit && (lines.length === 0 || c.matched !== refused + recorded)) lines.push(`${count(c.matched)} matched${lines.length ? '' : `, ${of}`}`);
  if (c.lifted > 0) lines.push(`${count(c.lifted)} let through by an always-allow rule or the allowlist`);
  const [value, last]: [(x: ReturnType<typeof ruleCounts>) => number, string] =
    refused > 0 ? [(x) => x.blocked + x.limited, 'Last one refused'] : recorded > 0 ? [(x) => x.blockLogged + x.limitLogged, 'Last one recorded'] : [(x) => x.matched, limit ? 'Last one checked' : 'Last one'];
  return { total, lines, last, acted: refused + recorded > 0, matched: c.matched, value: (x: Range['rows'][number]) => value(ruleCounts([x], id)) };
}

// Lately shows what a rule did over the picked range, and any open anomaly.
export function Lately({ rule, published }: { rule: Rule; published: boolean }) {
  const r = useRange();
  const id = rule.id;
  const anomalies = useQuery(anomaliesQuery);
  const open = (anomalies.data?.anomalies ?? []).filter((a) => a.rule === id && a.state !== 'resolved');
  const d = did(rule, r, id);
  const last = r.rows.filter((x) => d.value(x) > 0).reduce((t, x) => Math.max(t, Date.parse(x.minute)), 0);
  return (
    <Card title={r.title.charAt(0).toUpperCase() + r.title.slice(1)} region info={`Counts from every edge, for the version each request was served by. Every request is counted, not sampled.${rule.limit === undefined ? '' : ' A request refused with 400 for a missing value, or with 503 while Valkey is down, was not over the limit, so it is not among the refused.'}${rule.settings?.ban === undefined ? '' : ' Later requests refused because the client is banned are not counted here.'}`}>
      <div className="flex flex-col gap-3 text-sm">
        {!r.q.data ? (
          <ErrorBox error={r.q.error} />
        ) : !published && d.matched === 0 ? (
          <p className="text-body">This rule is not live yet, so there is nothing to count.</p>
        ) : d.total === 0 ? (
          <p className="text-body">No requests reached the edges.</p>
        ) : (
          <>
            <p className="text-base font-medium text-heading">{d.lines[0]}</p>
            {d.lines.slice(1).map((l) => (
              <p key={l} className="text-body">
                {l}
              </p>
            ))}
            {last > 0 && (
              <p className="text-body">
                {d.last} between {clock(last, true)} and {clock(last + r.step * 60_000, r.step >= 60)}
              </p>
            )}
            {d.matched > 0 && !rule.ops && (rule.limit === undefined || d.acted) && <Mostly rule={rule} r={r} />}
            <Spark rows={r.rows} from={r.from} to={r.to} value={d.value} />
          </>
        )}
        {open.length > 0 && (
          <ul className="flex flex-col gap-1">
            {open.map((a) => (
              <li key={a.id}>
                <span className="font-medium text-heading">
                  {stateWords(a)}: {label(a.signal)}
                </span>{' '}
                <span className="text-body">{a.summary}.</span>{' '}
                <Link to="/notifications" className="font-medium text-heading underline">
                  Notifications
                </Link>
              </li>
            ))}
          </ul>
        )}
        <RangePicker r={r} />
      </div>
    </Card>
  );
}

// Mostly names the routes the rule matched most on, or for a rate limit, went
// over it most. It needs the edges' access logs, so it can have nothing to say.
function Mostly({ rule, r }: { rule: Rule; r: Range }) {
  // Routes are counted by the hour, so this covers every hour the range touches.
  const hour = 3_600_000;
  const span = `from=${new Date(Math.floor(r.from / hour) * hour).toISOString()}&to=${new Date(Math.ceil(r.to / hour) * hour).toISOString()}`;
  const q = useQuery({
    queryKey: ['routes', 'rule', rule.id, span],
    queryFn: () => api<{ routes: RouteStats[] }>('GET', `/api/observed-routes?rule=${encodeURIComponent(rule.id)}&${span}&limit=3`),
    enabled: useCan()('stats.read'),
  });
  if (!q.data?.routes.length) return null;
  return (
    <div className="text-body">
      {rule.limit === undefined ? 'Matched' : 'Over the limit'} mostly on
      <ul className="mt-1">
        {q.data.routes.map((x) => (
          <li key={x.id}>
            <Link to={`/routes/${x.id}`} title={x.host} className="font-mono wrap-anywhere underline">
              {x.method} {x.template}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

// Explained gives a list's entries their meaning, in groups. It saves at once,
// apart from the draft, so it works on the entries as saved.
export function Explained({ list }: { list: string }) {
  const d = useDraft();
  const canWrite = useContext(CanWrite);
  const t = useTexts();
  const [editing, setEditing] = useState(false);
  const saved = own((d.draft.config.global.lists ?? {}) as Lists, list);
  const text = t.list(list);
  const { groups, rest } = grouped(saved?.values ?? [], text?.body.groups);
  return (
    <Card id="explained" title="What the entries mean" info="Headings for the entries, shown on the page of every rule that uses the list. They save at once, without a publish, and no edge gets them.">
      {!saved || t.renaming('list', list) ? (
        <p className="text-sm text-body">Save the draft first to explain its entries.</p>
      ) : !t.loaded ? (
        <ErrorBox error={t.error} />
      ) : editing ? (
        <GroupsForm list={list} values={saved.values} text={text} onClose={() => setEditing(false)} />
      ) : (
        <div className="flex flex-col gap-3 text-sm">
          {groups.length === 0 && <p className="text-body">Nobody has explained these entries yet.</p>}
          {groups.map((g) => (
            <Fold key={g.heading} title={`${g.heading} (${g.values.length})`}>
              {g.about && <p className="max-w-prose text-body">{g.about}</p>}
              <Entries values={g.values} />
            </Fold>
          ))}
          {groups.length > 0 && rest.length > 0 && (
            <Fold title={`Not explained yet (${rest.length})`}>
              <Entries values={rest} />
            </Fold>
          )}
          {text && (
            <p className="text-muted">
              {who(text.updated_by)}, {when(text.updated_at)}
            </p>
          )}
          {canWrite && (
            <div>
              <Button onClick={() => setEditing(true)}>{groups.length ? 'Edit explanations' : 'Explain the entries'}</Button>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

// A group's entries stay as typed until saved, one per line.
interface GroupText {
  heading: string;
  about: string;
  text: string;
}

const entriesOf = (g: GroupText) => g.text.split('\n').filter((v) => v !== '');

function GroupsForm({ list, values, text, onClose }: { list: string; values: string[]; text: Written<{ groups: ListGroup[] }> | undefined; onClose: () => void }) {
  const toForm = (gs: ListGroup[] | undefined): GroupText[] => grouped(values, gs).groups.map((g) => ({ heading: g.heading, about: g.about, text: g.values.join('\n') }));
  const [start] = useState(text);
  const [groups, setGroups] = useState(() => toForm(start?.body.groups));
  const [initial] = useState(() => JSON.stringify(groups));
  const { save, theirs, error } = useSaveTexts('lists', list, start?.revision ?? 0, onClose);
  const changed = JSON.stringify(groups) !== initial;
  useLeaveGuard(changed ? 'Your explanations are not saved. Leave and lose them?' : undefined);
  const said = new Set(groups.flatMap(entriesOf));
  const rest = values.filter((v) => !said.has(v));
  const set = (i: number, g: Partial<GroupText>) => setGroups((gs) => gs.map((x, n) => (n === i ? { ...x, ...g } : x)));
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate({ groups: groups.map((g) => ({ heading: g.heading, about: g.about, values: entriesOf(g) })) });
      }}
    >
      <p className="max-w-prose text-sm text-body">Add a group and it takes every entry not explained yet. Delete the lines that don't belong, then add the next group for those.</p>
      <fieldset disabled={save.isPending} className="contents">
        {groups.map((g, i) => (
          <fieldset key={i} className="flex max-w-2xl flex-col gap-3 border-l border-line pl-4">
            <legend className="sr-only">Group {i + 1}</legend>
            <Input label="Heading" required maxLength={60} placeholder="such as: SQL injection" value={g.heading} onChange={(e) => set(i, { heading: e.target.value })} />
            <Input label="What these are" maxLength={200} placeholder="such as: Commands that read or slow down a database" value={g.about} onChange={(e) => set(i, { about: e.target.value })} />
            <label className="flex flex-col gap-1 text-sm">
              <span className="font-medium text-heading">Entries, one per line</span>
              <textarea className="font-mono" rows={Math.min(12, g.text.split('\n').length + 1)} value={g.text} onChange={(e) => set(i, { text: e.target.value })} />
            </label>
            <div>
              <Button onClick={() => setGroups((gs) => gs.filter((_, n) => n !== i))}>Remove group</Button>
            </div>
          </fieldset>
        ))}
        <p className="text-sm text-body">{rest.length === 0 ? 'Every entry is explained.' : `Not explained yet: ${rest.length} of ${values.length}.`}</p>
        <div>
          <Button disabled={rest.length === 0 || groups.length >= 50} onClick={() => setGroups((gs) => [...gs, { heading: '', about: '', text: rest.join('\n') }])}>
            Add group
          </Button>
        </div>
        {theirs && <Theirs by={theirs} onTake={() => setGroups(toForm(theirs.body.groups))} />}
      </fieldset>
      <ErrorBox error={error} where={(path) => path.replace(/^groups\[(\d+)\].*/, (_, n) => `Group ${Number(n) + 1}`)} />
      <div className="flex gap-2">
        <Button type="submit" variant="primary" disabled={!changed || save.isPending}>
          Save explanations
        </Button>
        <Button onClick={onClose}>Cancel</Button>
      </div>
    </form>
  );
}
