import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { api, type Config, type Diff, type Json } from '../api';
import { useOptionalDraft } from '../draft';
import { ruleLink } from '../phases';
import { Link } from '../router';
import { Badge, Button, download, ErrorBox, Hint, Notice, Input, Page, Table, ago, when, who } from '../ui';
import { outcomeSays } from '../guard';
import { guardWords } from '../GuardForm';
import { DiffView, isEmpty } from './DiffView';
import { RangeSelect, ranges, useRangeKey } from './Fleet';

export interface Event {
  seq: number;
  occurred_at: string;
  actor: string;
  action: string;
  target: string;
  // Fields read here; the rest is shown as JSON.
  details: {
    changes?: Diff;
    broken_at?: number;
    verified_to?: number;
    name?: string;
    baseline?: number;
    signals?: Record<string, Json>;
    before?: Json;
    after?: Json;
    guard_settings?: Json;
    guard_override?: Json;
    kill_switch?: { rate_limit?: boolean; auth?: boolean; block?: boolean };
  } | null;
}

// said is what each audit action did, in words. The dashboard's quiet
// list says which it leaves out.
export const said: Record<string, string> = {
  'config.publish': 'published',
  'config.revert': 'reverted',
  'config.rollback': 'rolled back',
  'config.save': 'saved the',
  'config.rebase': 'rebased the',
  'config.copy_to_draft': 'copied a version to the',
  'config.import': 'imported config',
  'config.overlay_publish': 'published autopilot rules as',
  'config.adopt': 'adopted an autopilot rule into the',
  'canary.manage': 'changed the canary',
  'canary.step': 'stepped the canary',
  'canary.promote': 'promoted the canary',
  'canary.abort': 'aborted the canary',
  'capture.start': 'started a live test of',
  'capture.stop': 'ended the live test of',
  'past_requests.search': 'searched past requests for',
  'guard.rollback': 'rolled back',
  'guard.canary_abort': 'aborted the canary',
  'guard.alert': 'raised an alert on',
  'settings.save': 'changed settings',
  'settings.guard': 'changed guard settings',
  'settings.autopilot': 'changed autopilot settings',
  'settings.bans': 'changed the limits on bans set by people',
  'settings.traffic_map': 'changed where the edges are on the war room map',
  'user.create': 'added user',
  'user.disable': 'disabled user',
  'user.roles': 'changed roles of',
  'token.create': 'created token',
  'token.revoke': 'revoked token',
  'jwks.keys_changed': 'saw new signing keys for',
  'verified_bots.changed': 'saw new crawler ranges at',
  'verified_bots.removed': 'dropped the crawler ranges of',
  'auth.login.success': 'signed in',
  'auth.login.failure': 'failed to sign in as',
  'auth.logout': 'signed out',
  'auth.identity.link': 'linked a sign-in provider',
  'auth.identity.unlink': 'unlinked a sign-in provider',
  'audit.verify': 'checked the audit log',
  'config.export': 'exported',
  'rule.texts': 'explained',
  'list.texts': 'explained the entries of',
  'audit.export': 'exported the audit log',
  'auth.password.change': 'changed the password of',
  'route.delete': 'deleted route',
  'route.delete_all': 'deleted every route',
  'route_pattern.create': 'grouped routes as',
  'route_pattern.delete': 'stopped grouping routes as',
  'settings.notifications': 'changed notification settings',
  'settings.renamed': 'renamed old signal names in',
  'anomaly.fire': 'found an anomaly on',
  'anomaly.resolve': 'resolved an anomaly on',
  'attention.ack': 'acknowledged',
  'attention.undo': 'undid the acknowledgement of',
  'attention.cleared': 'noted this has cleared:',
  'denylist.source_added': 'added the IP list',
  'denylist.source_enabled': 'turned on the IP list',
  'denylist.source_disabled': 'turned off the IP list',
  'denylist.source_removed': 'removed the IP list',
  'denylist.changed': 'saw a changed IP list at',
  'ip_list.added': 'added the IP list',
  'ip_list.enabled': 'turned on the IP list',
  'ip_list.disabled': 'turned off the IP list',
  'ip_list.removed': 'removed the IP list',
  'ip_list.updated': 'changed the IP list',
  'ip_list.changed': 'saw a changed IP list at',
  'ban.created': 'banned',
  'ban.updated': 'changed the ban on',
  'ban.lifted': 'lifted the ban on',
};

// The categories the log narrows to, each a list of actions.
const categories: [string, string[]][] = [
  ['Releases', ['config.publish', 'config.revert', 'config.rollback', 'config.import', 'config.overlay_publish', 'canary.step', 'canary.promote', 'canary.abort', 'capture.start', 'capture.stop', 'past_requests.search', 'guard.rollback', 'guard.canary_abort', 'guard.alert']],
  ['Draft', ['config.save', 'config.rebase', 'config.copy_to_draft', 'config.adopt', 'config.export', 'rule.texts', 'list.texts']],
  ['Settings', ['settings.guard', 'settings.notifications', 'settings.renamed', 'settings.autopilot', 'settings.autopilot_price', 'settings.traffic_map', 'settings.bans']],
  ['Anomalies', ['anomaly.fire', 'anomaly.resolve', 'attention.ack', 'attention.undo', 'attention.cleared']],
  ['Users and tokens', ['user.create', 'user.disable', 'user.roles', 'token.create', 'token.revoke', 'auth.password.change']],
  ['Sign-ins', ['auth.login.success', 'auth.login.failure', 'auth.logout', 'auth.identity.link', 'auth.identity.unlink']],
  ['Routes', ['route.delete', 'route.delete_all', 'route_pattern.create', 'route_pattern.delete']],
  ['Keys and crawlers', ['jwks.keys_changed', 'verified_bots.changed', 'verified_bots.removed']],
  ['IP lists and bans', ['denylist.source_added', 'denylist.source_enabled', 'denylist.source_disabled', 'denylist.source_removed', 'denylist.changed', 'ip_list.added', 'ip_list.enabled', 'ip_list.disabled', 'ip_list.removed', 'ip_list.updated', 'ip_list.changed', 'ban.created', 'ban.updated', 'ban.lifted']],
  ['Audit log', ['audit.verify', 'audit.export']],
];

// Target is an event's target, linked to its page when it has one: a
// version, or a rule the draft still has.
function Target({ target, cfg }: { target: string; cfg: Config | undefined }) {
  const v = /^version (\d+)$/.exec(target)?.[1];
  const r = /^rule (.+)$/.exec(target)?.[1];
  const to = v ? `/versions/${v}` : r && ruleLink(cfg, r);
  const text = <span className="wrap-anywhere text-heading">{target}</span>;
  return to ? (
    <Link to={to} className="underline">
      {text}
    </Link>
  ) : (
    text
  );
}

// flat lists an object's leaf values by dotted path, to compare two.
const flat = (v: Json, at = ''): [string, string][] =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? Object.entries(v).flatMap(([k, x]) => flat(x, at ? `${at}.${k}` : k)) : [[at, JSON.stringify(v)]];

// Changed is a before and after pair as the settings that differ, such as
// a guard settings save, rather than two whole copies.
function Changed({ before, after, words }: { before: Json; after: Json; words?: ((path: string, value: string | undefined) => readonly [string, string]) | undefined }) {
  const was = new Map(flat(before));
  const is = new Map(flat(after));
  const keys = [...new Set([...was.keys(), ...is.keys()])].filter((k) => was.get(k) !== is.get(k));
  if (!keys.length) return <p className="text-body">No settings changed.</p>;
  return (
    <ul className="font-mono wrap-anywhere">
      {keys.map((k) => {
        const [label, from] = words ? words(k, was.get(k)) : [k, was.get(k) ?? 'unset'];
        const to = words ? words(k, is.get(k))[1] : (is.get(k) ?? 'unset');
        return (
          <li key={k}>
            {label && `${label}: `}
            {from} → {to}
          </li>
        );
      })}
    </ul>
  );
}

// pairOf is an event's before and after: a settings save's own pair, or a
// publish's guard override beside the settings it replaced.
const pairOf = (e: Event): [Json, Json] | undefined =>
  e.details?.before !== undefined && e.details.after !== undefined
    ? [e.details.before ?? {}, e.details.after]
    : e.details?.guard_settings !== undefined && e.details.guard_override !== undefined
      ? [e.details.guard_settings, e.details.guard_override]
      : undefined;
const paired = new Set(['before', 'after', 'guard_settings', 'guard_override']);

const example = {
  actor: 'such as user:admin',
  action: 'such as config.publish',
  target: 'such as version 2',
};

export function Audit() {
  const qc = useQueryClient();
  const draft = useOptionalDraft();
  const [range, pick] = useRangeKey();
  // From when the page opened, so loaded pages stay as time passes.
  const [opened] = useState(Date.now);
  const since = new Date(opened - ranges[range].minutes * 60_000).toISOString();
  const [picked, setPicked] = useState<string[]>([]);
  const [typed, setTyped] = useState({ actor: '', action: '', target: '', mentions: '' });
  // Filters apply once typing pauses, not on every keystroke.
  const [filter, setFilter] = useState(typed);
  useEffect(() => {
    const t = setTimeout(() => setFilter(typed), 300);
    return () => clearTimeout(t);
  }, [typed]);
  // A typed action narrows further than a category, so it replaces them.
  const action = filter.action || categories.filter(([c]) => picked.includes(c)).flatMap(([, a]) => a).join(',');
  const q = useInfiniteQuery({
    queryKey: ['audit', filter, action, since],
    initialPageParam: 0,
    queryFn: ({ pageParam }) => {
      const p = new URLSearchParams({ ...filter, action, since });
      if (pageParam) p.set('before', String(pageParam));
      return api<Event[]>('GET', `/api/audit?${p}`);
    },
    // The API returns 100 rows per page, newest first.
    getNextPageParam: (last) => (last.length === 100 ? last.at(-1)?.seq : undefined),
    // The old rows stay while new filters load, so the table does not blank.
    placeholderData: keepPreviousData,
  });
  // The leader's daily full verification is audited; its latest result is
  // the integrity badge, without re-reading the whole chain here.
  const lastCheck = useQuery({
    queryKey: ['audit', 'last-verify'],
    queryFn: () => api<Event[]>('GET', '/api/audit?action=audit.verify'),
  });
  const badge = lastCheck.data?.[0];
  const verify = useMutation({
    mutationFn: () =>
      api<{
        ok: boolean;
        verified_to: number;
        broken_at?: number;
        reason?: string;
      }>('POST', '/api/audit/verify'),
    // Verify and export each write an audit row, which the badge and list show.
    onSuccess: () => qc.invalidateQueries({ queryKey: ['audit'] }),
  });
  const exportAll = useMutation({
    mutationFn: async () => download(await api('POST', '/api/audit/export'), 'audit-export.json'),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['audit'] }),
  });
  const v = verify.data;
  // Suggestions come from the latest 100 events, whatever the filters.
  const recent = useQuery({
    queryKey: ['audit', 'recent'],
    queryFn: () => api<Event[]>('GET', '/api/audit'),
  });
  const seen = recent.data ?? [];
  const cfg = draft?.config;
  // Memoized: typing in a filter re-renders the page on every keystroke, and
  // a few loaded pages are hundreds of rows.
  const rows = useMemo(
    () =>
      q.data?.pages.flat().map((e) => (
        <tr key={e.seq}>
          <td className="text-right align-top tabular-nums">{e.seq}</td>
          <td className="min-w-24 align-top whitespace-normal">{when(e.occurred_at)}</td>
          <td className="align-top">{who(e.actor)}</td>
          <td className="min-w-72 whitespace-normal">
            <div className="flex flex-col gap-1">
              <span>
                {/* The code stays beside the words: the action filter takes it. */}
                <span className="font-medium text-heading">{said[e.action] ?? e.action}</span>{' '}
                {e.target !== who(e.actor) && <Target target={e.target} cfg={cfg} />} <code className="text-xs text-muted">{e.action}</code>
              </span>
              {/* A guard event's signals, in the words the dashboard uses. */}
              {e.details?.signals && (
                <ul className="flex flex-col gap-0.5">
                  {outcomeSays({ signals: e.details.signals, baseline_version: e.details.baseline }).map((line) => (
                    <li key={line}>{line}</li>
                  ))}
                </ul>
              )}
              {/* A save that changed only tests has an empty config diff; its other details still say what changed. */}
              {e.details?.changes && !isEmpty(e.details.changes) && (
                <details>
                  <summary className="cursor-pointer font-medium text-heading">Before and after</summary>
                  <DiffView diff={e.details.changes} />
                </details>
              )}
              {pairOf(e) && (
                <Changed before={pairOf(e)![0]} after={pairOf(e)![1]} words={e.action === 'settings.guard' || e.details?.guard_override !== undefined ? guardWords : undefined} />
              )}
              {e.details && (
                <dl className="grid grid-cols-[max-content_1fr] gap-x-3">
                  {Object.entries(e.details)
                    // A null detail, such as a token's unset scopes, says nothing.
                    .filter(([k, v]) => k !== 'changes' && k !== 'signals' && v !== null && !(pairOf(e) && paired.has(k)))
                    .map(([k, v]) => (
                      <div key={k} className="contents">
                        <dt className="text-body">{k.replaceAll('_', ' ')}</dt>
                        <dd className="font-mono wrap-anywhere">{typeof v === 'string' ? v : typeof v === 'boolean' ? (v ? 'yes' : 'no') : JSON.stringify(v)}</dd>
                      </div>
                    ))}
                </dl>
              )}
            </div>
          </td>
        </tr>
      )),
    [q.data, cfg],
  );
  return (
    <Page
      title="Audit log"
      info="Every change, sign-in and automatic action, append-only. Each row is chained to the one before it with a key kept outside the database, so an edited or deleted row breaks the chain. It is verified every 5 minutes and in full daily; Verify chain checks it now."
      actions={
        <>
          <RangeSelect value={range} onChange={pick} />
          <Button onClick={() => verify.mutate()} disabled={verify.isPending}>
            Verify chain
          </Button>
          <Button onClick={() => exportAll.mutate()} disabled={exportAll.isPending}>
            {exportAll.isPending ? 'Exporting…' : 'Export with HMACs'}
          </Button>
        </>
      }
    >
      {badge && (
        <p role="status" aria-label="Audit integrity">
          {badge.details?.broken_at ? (
            <Badge tone="red">tampering found at event {badge.details.broken_at}</Badge>
          ) : (
            <Badge tone="green">intact to event {badge.details?.verified_to}</Badge>
          )}{' '}
          <span className="text-sm text-body" title={when(badge.occurred_at)}>
            last full check {ago(badge.occurred_at)}
          </span>
        </p>
      )}
      {v && (
        <Notice tone={v.ok ? 'green' : 'red'}>{v.ok ? `No tampering found: events 1 to ${v.verified_to} are intact.` : `Tampering found at event ${v.broken_at}: ${v.reason}.`}</Notice>
      )}
      <ErrorBox error={verify.error ?? exportAll.error ?? q.error} />
      <form className="flex flex-col gap-1" onSubmit={(e) => e.preventDefault()}>
        <div className="flex flex-wrap items-end gap-2">
          {(['actor', 'action', 'target'] as const).map((k) => (
            <div key={k}>
              <Input label={`Filter by ${k}`} placeholder={example[k]} list={`audit-${k}`} value={typed[k]} onChange={(e) => setTyped({ ...typed, [k]: e.target.value })} />
              {/* The filter matches exactly, so offer the values already seen. */}
              <datalist id={`audit-${k}`}>
                {[...new Set(seen.map((e) => e[k]))].map((v) => (
                  <option key={v} value={v} />
                ))}
              </datalist>
            </div>
          ))}
          <Input label="Mentions" placeholder="such as login or vera" value={typed.mentions} onChange={(e) => setTyped({ ...typed, mentions: e.target.value })} />
        </div>
        <Hint>
          Actor, action and target match the whole value exactly; pick from the suggestions as you type. Mentions matches any part of the target or details, so a rule ID finds the
          saves that changed that rule and a username finds what happened to that user. A typed action replaces the categories below.
        </Hint>
      </form>
      <div role="group" aria-label="Category" className="flex flex-wrap items-center gap-2">
        <span className="eyebrow text-body">Category</span>
        {categories.map(([c]) => (
          <button
            key={c}
            type="button"
            aria-pressed={picked.includes(c)}
            onClick={() => setPicked(picked.includes(c) ? picked.filter((x) => x !== c) : [...picked, c])}
            className="rounded-full px-3 py-1 text-sm shadow-field hover:bg-soft aria-pressed:bg-brand aria-pressed:text-on-brand"
          >
            {c}
          </button>
        ))}
      </div>
      {/* Action, target and details share a cell so a row fits a laptop
          screen without scrolling sideways. */}
      <Table head={['#', 'When', 'Actor', 'Event']} num={[0]} empty={q.data && `No events match these filters in the ${ranges[range].label}.`}>
        {rows}
      </Table>
      {q.hasNextPage && (
        <Button onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
          Older events
        </Button>
      )}
      {/* The list stops at the range's start, not at the log's. */}
      {q.data && !q.hasNextPage && q.data.pages[0]!.length > 0 && (
        <p className="text-sm text-body">
          These are the events in the {ranges[range].label}. For older ones, {range === '30d' ? 'use' : 'pick a longer range or use'} Export with HMACs.
        </p>
      )}
    </Page>
  );
}
