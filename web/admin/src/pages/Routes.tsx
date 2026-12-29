import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { type ReactNode, useMemo, useState } from 'react';
import { api, type Config, type Draft, type Rule, type VersionDetail } from '../api';
import { Link, navigate, useSearch } from '../router';
import { Badge, Button, Card, ConfirmButton, ErrorBox, Input, Modal, Notice, Page, Pending, Table, Title, ago, when } from '../ui';
import { Investigate } from './Autopilot';
import { LogLink, useLogSearch } from '../logSearch';
import { type Mark, causeStatus, causeWords, clock, codeName, count, Key, Markers, MarkKeys, RangeSelect, ranges, statusOf, useMarks, useRangeKey } from './Fleet';
import { summary } from './Rules';
import { useVersions } from './Publish';

// Types mirror internal/admin/observed.go and routeflow.go.
export interface RouteStats {
  id: number;
  host: string;
  method: string;
  template: string;
  first_seen: string;
  last_seen: string;
  requests: number;
  // The part of requests counted from sampled access lines.
  estimated: number;
  // Set while every answer to the route has been an error.
  errors_only: boolean;
  status: number[];
  latency_ms_buckets: number[];
  actions: Record<string, number>;
  config_rules: Record<string, number>;
  logged_rules: Record<string, number>;
  rate_limit_rules: Record<string, number>;
  query_shapes: Record<string, number>;
  p50_ms: number;
  p95_ms: number;
}

interface RouteList {
  since: string;
  routes: RouteStats[];
  not_grouped: number;
  logged_requests: number;
  estimated_requests: number;
  reported_requests: number;
  suggestions: { host: string; pattern: string; routes: number }[];
  max_routes: number;
  max_error_routes: number;
}

interface RoutePattern {
  id: number;
  host: string;
  pattern: string;
  created_at: string;
}

interface RouteDetailData extends RouteStats {
  // Answers by status code, weighted like status, and the edge's upstream
  // failures by cause.
  status_codes: Record<string, number>;
  upstream_errors: Record<string, number>;
  since: string;
  series: {
    hour: string;
    requests: number;
    status: number[];
    actions: Record<string, number>;
  }[];
}

interface RuleMatch {
  id: string;
  match: 'always' | 'never' | 'depends';
  depends_on?: string[];
}

interface Flow {
  version: number | null;
  draft: boolean;
  sample: { method?: string; host: string; path: string };
  block_rule?: string;
  result: {
    rejected?: string;
    allowlist?: string;
    config_rules: string[];
    rate_limit_rules: string[];
    rate_limit_capped: boolean;
    preflight: boolean;
    settings: {
      auth_mode: string;
      accepted: string[];
      cors_policy: string;
      locale: boolean;
      responses: Record<string, string>;
      body_limit: number;
      upstream_timeout: string;
      ratelimit_headers: boolean;
      block: string;
      ban?: string;
    };
  };
  rules: {
    config: RuleMatch[];
    rate_limit: RuleMatch[];
    request_headers: RuleMatch[];
  };
}

// "*" is where the server sums keys past its caps.
const OTHER = '*';

// What each edge action did to the request, in an operator's words.
const actionWords: Record<string, string> = {
  allow: 'Forwarded to the upstream',
  rate_limited: 'Blocked by a rate limit rule',
  blocked: 'Blocked by an access rule',
  banned: 'Refused: the client IP is banned by an access rule that sets a ban',
  backstop: 'Blocked by the per-edge backstop',
  method: 'Refused: the method is not in upper case',
  host: 'Refused: the Host has a trailing dot, a non-numeric port or brackets around a non-IPv6 address',
  path: 'Refused: the path is malformed or has an ambiguous encoding such as %5C or a .. segment',
  auth: 'Refused: missing or invalid token',
  rate_limit_key: 'Refused: a rate limit key was missing',
  rate_limit_unavailable: 'Refused: rate limits could not be checked',
  payload_too_large: 'Refused: body too large',
  body_timeout: 'Refused: body sent too slowly',
  body_invalid: 'Refused: body could not be read',
  overloaded: 'Shed: the edge was at capacity',
  streams_overloaded: 'Shed: too many open streams',
  upstream_timeout: 'Upstream did not answer in time',
  upstream_error: 'Upstream could not be reached',
  upstream_tls: 'Upstream TLS handshake failed',
  client_gone: 'Client left before the answer',
  shutdown: 'Cut off: the edge was shutting down',
  panic: 'Edge error',
  untrusted_peer: 'Refused: not from a trusted proxy',
  ingress_secret: 'Refused: missing ingress secret',
  client_ip: 'Refused: no client IP',
  no_snapshot: 'Refused: the edge had no policy loaded',
  [OTHER]: 'Other',
};
const actionName = (d: string) => actionWords[d] ?? d;

// rate is a share for reading at a glance: one decimal below 10%, none above.
const rate = (n: number, d: number) => {
  if (!d) return '—';
  const p = (100 * n) / d;
  return n === 0 ? '0%' : p < 0.1 ? '<0.1%' : `${p.toFixed(p < 10 ? 1 : 0)}%`;
};

// page is how many routes the table shows at a time; thousands of rows at
// once would make every filter keystroke slow.
const page = 100;

// Actions that are not the edge refusing or shedding: the request was
// forwarded, also by a log only rule, or limited (its own column), or the
// upstream, client or edge shutdown ended it.
const notRefused = new Set(['allow', 'rate_limited', 'upstream_timeout', 'upstream_error', 'upstream_tls', 'client_gone', 'shutdown']);

// Derived figures for one route, shared by the list and the detail page.
function figures(r: RouteStats) {
  const limited = r.actions.rate_limited ?? 0;
  const rejected = Object.entries(r.actions).reduce((n, [d, c]) => (notRefused.has(d) ? n : n + c), 0);
  return {
    errors: r.status[5] ?? 0,
    limited,
    rejected,
    rules: Object.keys(r.config_rules).filter((k) => k !== OTHER),
  };
}

const shapeKeys = (shape: string) => (shape === '' ? [] : shape.split('&'));

// useHours is the picked range in whole hours, as routes are counted. One
// more than the range, so the hour in progress and the hour the range
// starts in are both whole; 30 days is the most kept.
export function useHours() {
  const [key, pick] = useRangeKey();
  const { minutes, label } = ranges[key];
  return { key, pick, label, hours: Math.min(720, minutes / 60 + 1) };
}

// phraseOf names the window, from the start the API says it counted.
const phraseOf = (label: string, hours: number, since: string) => `in the ${label} (since ${clock(Date.parse(since), hours > 24)})`;

// RouteName shows a route the way people say it: method, then host and path.
// Placeholders are styled so "{id}" reads as "any ID", not literal text.
function RouteName({ r, link }: { r: Pick<RouteStats, 'id' | 'method' | 'host' | 'template'>; link?: boolean }) {
  const path = r.template.split(/(\{[a-z*]+\})/).map((part, i) =>
    /^\{[a-z*]+\}$/.test(part) ? (
      <span key={i} className="rounded-xs bg-soft px-0.5 text-muted">
        {part}
      </span>
    ) : (
      part
    ),
  );
  const body = (
    <span className="font-mono break-all">
      <span className="mr-1.5 inline-block min-w-12 font-sans text-xs font-semibold text-heading">{r.method}</span>
      {path}
    </span>
  );
  return link ? (
    <Link to={`/routes/${r.id}`} className="hover:underline">
      {body}
    </Link>
  ) : (
    body
  );
}

const flags = [
  ['errors', 'Has 5xx'],
  ['limited', 'Rate limited'],
  ['rejected', 'Refused or shed'],
  ['norule', 'No access rule matched'],
  ['recent', 'Seen in the last hour'],
] as const;

// Columns of the routes table; sortable ones name the figure they sort by.
// Outcome sorts by 5xx share, the part most worth finding.
const columns = ['Route', 'Requests', 'Outcome', 'p95', 'Last seen'];
const sortKeys: Record<number, string> = {
  0: 'route',
  1: 'requests',
  2: 'outcome',
  3: 'p95',
  4: 'last',
};

// Outcome is one bar of a route's requests by the edge's action:
// forwarded, rate limited, and refused or shed. A 5xx can come from any of
// them (a 503 when shed, a 502 from the upstream), so the text gives its
// share apart from the bar.
function Outcome({ r, f }: { r: RouteStats; f: ReturnType<typeof figures> }) {
  const forwarded = Math.max(0, r.requests - f.limited - f.rejected);
  const parts = [
    ['forwarded', forwarded, 'bg-heading/75'],
    ['rate limited', f.limited, 'bg-warning'],
    ['refused or shed', f.rejected, 'bg-muted'],
  ] as const;
  const total = Math.max(1, forwarded + f.limited + f.rejected);
  const text = `${parts.map(([name, n]) => `${rate(n, r.requests)} ${name}`).join(', ')}; ${rate(f.errors, r.requests)} answered 5xx`;
  return (
    <span title={text} className="flex h-2.5 w-32 overflow-hidden rounded-xs bg-soft">
      <span className="sr-only">{text}</span>
      {parts.map(([name, n, color]) => (
        <span key={name} aria-hidden className={color} style={{ width: `${(100 * n) / total}%` }} />
      ))}
    </span>
  );
}

export function Routes({ can }: { can: (p: string) => boolean }) {
  const qc = useQueryClient();
  const [params, set] = useSearch();
  const range = useHours();
  const { hours } = range;
  const search = params.get('q') ?? '';
  const host = params.get('host') ?? '';
  const method = params.get('method') ?? '';
  const show = params.get('show') ?? '';
  const on = useMemo(() => new Set(show.split(',').filter(Boolean)), [show]);
  const sortBy = params.get('sort') ?? 'requests';
  const asc = params.get('dir') === 'asc';
  const q = useQuery({
    queryKey: ['routes', hours],
    queryFn: () => api<RouteList>('GET', `/api/observed-routes?hours=${hours}`),
    refetchInterval: 15_000,
  });
  const routes = q.data?.routes;
  // "Seen in the last hour" is relative to the data's fetch, not to render.
  const asOf = q.dataUpdatedAt;
  const phrase = q.data ? phraseOf(range.label, hours, q.data.since) : `in the ${range.label}`;

  const hosts = useMemo(() => [...new Set(routes?.map((r) => r.host))].sort(), [routes]);
  const methods = useMemo(() => [...new Set(routes?.map((r) => r.method))].sort(), [routes]);
  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const hourAgo = asOf - 3600_000;
    const list = (routes ?? [])
      .map((r) => ({ r, f: figures(r) }))
      .filter(({ r, f }) => {
        if (host && r.host !== host) return false;
        if (method && r.method !== method) return false;
        if (on.has('errors') && f.errors === 0) return false;
        if (on.has('limited') && f.limited === 0) return false;
        if (on.has('rejected') && f.rejected === 0) return false;
        if (on.has('norule') && f.rules.length > 0) return false;
        if (on.has('recent') && Date.parse(r.last_seen) < hourAgo) return false;
        if (!needle) return true;
        const text = [r.method, r.host, r.template, ...Object.keys(r.query_shapes), ...f.rules, ...Object.keys(r.rate_limit_rules)].join(' ').toLowerCase();
        return needle.split(/\s+/).every((w) => text.includes(w));
      });
    const key = ({ r, f }: (typeof list)[number]): number | string =>
      ({
        route: r.template,
        requests: r.requests,
        outcome: f.errors / r.requests,
        p95: r.p95_ms,
        last: Date.parse(r.last_seen),
      })[sortBy] ?? r.requests;
    return list.sort((a, b) => {
      const x = key(a);
      const y = key(b);
      const c = typeof x === 'string' ? x.localeCompare(String(y)) : x - Number(y);
      return asc ? c : -c;
    });
  }, [routes, search, host, method, on, sortBy, asc, asOf]);

  const toggle = (k: string) => {
    const next = new Set(on);
    if (next.has(k)) next.delete(k);
    else next.add(k);
    set({ show: [...next].join(',') });
  };
  const sortCol = Number(Object.entries(sortKeys).find(([, k]) => k === sortBy)?.[0] ?? 1);
  const onSort = (col: number) => {
    const k = sortKeys[col]!;
    // Names sort A to Z first; figures largest first.
    const firstAsc = k === 'route';
    set({
      sort: k === 'requests' ? '' : k,
      dir: k === sortBy ? (asc ? '' : 'asc') : firstAsc ? 'asc' : '',
    });
  };
  const filtered = search || host || method || on.size > 0;
  const [shown, setShown] = useState(page);

  const deleteAll = useMutation({
    mutationFn: () => api('DELETE', '/api/observed-routes'),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['routes'] }),
  });
  const group = useMutation({
    mutationFn: (s: { host: string; pattern: string }) => api('POST', '/api/route-patterns', s),
    onSuccess: () => (qc.invalidateQueries({ queryKey: ['routes'] }), qc.invalidateQueries({ queryKey: ['route-patterns'] })),
  });

  return (
    <Page
      title="Routes"
      info="Built from the edges' access logs, which the log shipper posts to admin, so the edge does no extra work for this page. A route is a host, a method and a path where IDs, UUIDs and tokens are replaced by placeholders such as {id}."
      actions={<RangeSelect value={range.key} onChange={range.pick} />}
    >
      <ErrorBox error={q.error ?? deleteAll.error ?? group.error} />
      {q.data && <Coverage d={q.data} phrase={phrase} />}
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-end gap-3">
          <Input label="Search" type="search" className="min-w-56 flex-1" placeholder="Path, host, query key or rule" value={search} onChange={(e) => set({ q: e.target.value })} />
          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium text-heading">Host</span>
            <select value={host} onChange={(e) => set({ host: e.target.value })}>
              <option value="">All hosts</option>
              {hosts.map((h) => (
                <option key={h}>{h}</option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium text-heading">Method</span>
            <select value={method} onChange={(e) => set({ method: e.target.value })}>
              <option value="">All methods</option>
              {methods.map((m) => (
                <option key={m}>{m}</option>
              ))}
            </select>
          </label>
        </div>
        <div role="group" aria-label="Show only" className="flex flex-wrap items-center gap-2">
          <span className="eyebrow text-body">Show only</span>
          {flags.map(([k, label]) => (
            <button
              key={k}
              type="button"
              aria-pressed={on.has(k)}
              onClick={() => toggle(k)}
              className="rounded-full px-3 py-1 text-sm shadow-field hover:bg-soft aria-pressed:bg-brand aria-pressed:text-on-brand"
            >
              {label}
            </button>
          ))}
          {filtered && (
            <button type="button" className="text-sm text-body underline" onClick={() => set({ q: '', host: '', method: '', show: '' })}>
              Clear filters
            </button>
          )}
        </div>
        {routes && (
          <p role="status" className="text-sm text-body">
            {filtered ? `${count(rows.length)} of ${count(routes.length)} routes match.` : `${count(routes.length)} routes ${phrase}.`}
          </p>
        )}
      </div>
      {!q.data ? (
        <Pending error={q.error} />
      ) : (
        <Table
          head={columns}
          num={[1, 3]}
          sort={{
            by: sortCol,
            desc: !asc,
            cols: Object.keys(sortKeys).map(Number),
            onSort,
          }}
          empty={filtered ? 'No route matches these filters.' : `No route had traffic ${phrase}.`}
        >
          {rows.slice(0, shown).map(({ r, f }) => {
            return (
              <tr key={r.id}>
                <td className="min-w-64">
                  <RouteName r={r} link />
                  {r.errors_only && (
                    <span className="ml-2">
                      <Badge tone="amber">only errors so far</Badge>
                    </span>
                  )}
                  <span className="block text-sm break-all text-muted">{r.host}</span>
                </td>
                <td className="text-right tabular-nums">
                  {r.estimated > 0 && <span title="Estimated from sampled access logs">≈ </span>}
                  {count(r.requests)}
                </td>
                <td>
                  <Outcome r={r} f={f} />
                </td>
                <td className="text-right tabular-nums">{ms(r.p95_ms)}</td>
                <td>
                  <time dateTime={r.last_seen} title={when(r.last_seen)}>
                    {ago(r.last_seen)}
                  </time>
                </td>
              </tr>
            );
          })}
        </Table>
      )}
      {rows.length > shown && (
        <Button className="self-start" onClick={() => setShown(shown + page)}>
          Show {count(Math.min(page, rows.length - shown))} more of {count(rows.length - shown)}
        </Button>
      )}
      {q.data && q.data.suggestions.length > 0 && (
        <Card
          title="Similar routes"
          info="These paths differ only in their last segment, such as article names. Grouping them makes one route whose counts are their sum, and new paths like them join it. Existing history moves with them."
        >
          <ul className="flex flex-col gap-2">
            {q.data.suggestions.map((s) => (
              <li key={s.host + s.pattern} className="flex flex-wrap items-center justify-between gap-2">
                <span className="min-w-0 text-body">
                  <span className="font-mono break-all text-heading">
                    {s.host}
                    {s.pattern.replace(/\*$/, '')}
                    <span className="rounded-xs bg-soft px-0.5 text-muted">{'{*}'}</span>
                  </span>
                  : {s.routes} routes
                </span>
                {can('routes.manage') && (
                  <Button disabled={group.isPending} onClick={() => group.mutate({ host: s.host, pattern: s.pattern })}>
                    Group as one route
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </Card>
      )}
      {q.data && <CoverageNote d={q.data} phrase={phrase} />}
      <Groupings can={can} />
      {can('routes.manage') && routes && routes.length > 0 && (
        <Card title="Delete routes">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-body">Deletes every route's counts and history. Routes are collected again from new traffic.</p>
            <ConfirmButton
              variant="danger"
              title="Delete every route?"
              action="Delete all routes"
              disabled={deleteAll.isPending}
              onConfirm={() => deleteAll.mutate()}
              confirm="Their counts and history are deleted. Routes are collected again from new traffic, so live routes reappear within a minute."
            >
              Delete all
            </ConfirmButton>
          </div>
        </Card>
      )}
    </Page>
  );
}

// ms shows a latency bucket's upper bound: the true figure is at most this.
const ms = (v: number) => (v === 0 ? '—' : v >= 1000 ? `≤ ${v / 1000} s` : `≤ ${v} ms`);

// ShipperHint says where access logs come from, for a screen with none.
// Its first words continue the sentence before it.
export function ShipperHint() {
  return (
    <>
      If none come back, check the log shipper: counts are built from the edges' access logs, which it posts to admin. The Helm
      chart runs one by default (<code>logShipper.enabled</code>). Elsewhere, send each edge container's output to <code>/v1/logs/access</code> with the token in admin's{' '}
      <code>LOG_INGEST_TOKEN_FILE</code>.
    </>
  );
}

// Coverage says how complete the counts are: the access lines admin
// received, against the requests the edges counted themselves.
function Coverage({ d, phrase }: { d: RouteList; phrase: string }) {
  if (d.logged_requests === 0 && d.routes.length === 0)
    return (
      <Card title={`No access logs ${phrase}`}>
        <p className="max-w-prose text-body">
          After Delete all, routes come back within a minute of new traffic. <ShipperHint />
        </p>
      </Card>
    );
  const share = d.reported_requests ? Math.min(1, d.logged_requests / d.reported_requests) : 1;
  return (
    <>
      {share < 0.9 && (
        <Notice tone="amber">
          Fewer requests were logged than the edges served, so the counts here are low. Lines are dropped when an edge's log buffer or the shipper falls behind, and an edge that does not say its
          sample rate in its access lines has each sampled line counted once.
        </Notice>
      )}
      {d.not_grouped > 0 && (
        <Notice tone="amber">
          {count(d.not_grouped)} requests are not grouped into a route: they went to paths too long to group, or to new routes past the limit of {count(d.max_routes)} routes, or of{' '}
          {count(d.max_error_routes)} routes answered only with errors. Delete routes you no longer need, or group similar ones.
        </Notice>
      )}
    </>
  );
}

// CoverageNote says how the counts were made, below the table they fill.
function CoverageNote({ d, phrase }: { d: RouteList; phrase: string }) {
  if (d.logged_requests === 0 && d.routes.length === 0) return null;
  return (
    <p className="text-sm text-body">
      Counted from the access logs: {count(d.logged_requests)} requests
      {d.reported_requests > 0 && `, ${rate(Math.min(d.logged_requests, d.reported_requests), d.reported_requests)} of the ${count(d.reported_requests)} the edges served ${phrase}`}.{' '}
      {d.estimated_requests > 0
        ? `${count(d.estimated_requests)} of them are estimated, marked ≈: the edges log only a share of allowed requests (LOG_SAMPLE_RATE), and each logged one counts for the requests it stands for. Refused requests and 5xx are logged every time, so they are exact.`
        : 'Counts are exact for what was logged.'}
    </p>
  );
}

function QueryKeys({ shape }: { shape: string }) {
  if (shape === OTHER) return <span className="text-body">Other shapes</span>;
  const keys = shapeKeys(shape);
  if (keys.length === 0) return <span className="text-body">No query</span>;
  return (
    <>
      {keys.map((k) => (
        <code key={k} className="rounded-xs bg-soft px-1 text-xs text-heading">
          {k}
        </code>
      ))}
    </>
  );
}

// Groupings lists the patterns that group paths into routes, and adds them.
function Groupings({ can }: { can: (p: string) => boolean }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ['route-patterns'],
    queryFn: () => api<RoutePattern[]>('GET', '/api/route-patterns'),
  });
  const [host, setHost] = useState('');
  const [pattern, setPattern] = useState('');
  const done = () => (qc.invalidateQueries({ queryKey: ['routes'] }), qc.invalidateQueries({ queryKey: ['route-patterns'] }));
  const add = useMutation({
    mutationFn: () =>
      api('POST', '/api/route-patterns', {
        host: host.trim().toLowerCase(),
        pattern: pattern.trim(),
      }),
    onSuccess: () => (setPattern(''), done()),
  });
  const remove = useMutation({
    mutationFn: (id: number) => api('DELETE', `/api/route-patterns/${id}`),
    onSuccess: done,
  });
  return (
    <details className="rounded-card bg-panel shadow-card">
      <summary className="cursor-pointer px-6 py-4 font-medium text-heading">Groupings ({q.data?.length ?? 0})</summary>
      <div className="flex flex-col gap-4 border-t border-line px-6 py-4">
        <p className="max-w-prose text-body">
          A grouping makes every path that fits it one route. A <code>*</code> stands for exactly one path segment, so <code>/blog/*</code> groups <code>/blog/hello</code> but not{' '}
          <code>/blog/2026/hello</code>. Creating one merges the matching routes and their history. Deleting one keeps the merged route; new paths are grouped as before.
        </p>
        <ErrorBox error={q.error ?? add.error ?? remove.error} />
        {q.data && q.data.length > 0 && (
          <Table head={['Pattern', 'Host', 'Added', '']}>
            {q.data.map((p) => (
              <tr key={p.id}>
                <td className="font-mono">{p.pattern}</td>
                <td>{p.host || 'Every host'}</td>
                <td>{when(p.created_at)}</td>
                <td className="text-right">
                  {can('routes.manage') && (
                    <ConfirmButton
                      variant="danger"
                      title={`Delete the grouping ${p.pattern}?`}
                      action="Delete grouping"
                      onConfirm={() => remove.mutate(p.id)}
                      confirm="The route it made stays with its history. New paths are no longer grouped by it."
                    >
                      Delete
                    </ConfirmButton>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        )}
        {can('routes.manage') && (
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              add.mutate();
            }}
          >
            <Input label="Pattern" required placeholder="/blog/*" className="min-w-48" value={pattern} onChange={(e) => setPattern(e.target.value)} />
            <Input label="Host" hint="Empty for every host." placeholder="api.example.com" className="min-w-48" value={host} onChange={(e) => setHost(e.target.value)} />
            <Button type="submit" disabled={add.isPending || !pattern.trim()}>
              {add.isPending ? 'Adding…' : 'Add grouping'}
            </Button>
          </form>
        )}
      </div>
    </details>
  );
}

// --- One route ---

export function RouteDetail({ id, can }: { id: number; can: (p: string) => boolean }) {
  const qc = useQueryClient();
  const logs = useLogSearch();
  const range = useHours();
  const { hours } = range;
  const [opened] = useState(Date.now);
  const marks = useMarks(opened - hours * 3600_000);
  const q = useQuery({
    queryKey: ['route', id, hours],
    queryFn: () => api<RouteDetailData>('GET', `/api/observed-routes/${id}?hours=${hours}`),
    refetchInterval: 15_000,
  });
  const del = useMutation({
    mutationFn: () => api('DELETE', `/api/observed-routes/${id}`),
    onSuccess: () => (qc.invalidateQueries({ queryKey: ['routes'] }), navigate('/routes', { force: true })),
  });
  const [adding, setAdding] = useState(false);
  if (!q.data)
    return q.error && (q.error as { status?: number }).status === 404 ? (
      <Page title="Route not found">
        <p className="text-body">This route was deleted, or it has had no traffic for 30 days.</p>
        <p>
          <Link to="/routes" className="font-medium text-heading underline">
            Back to routes
          </Link>
        </p>
      </Page>
    ) : (
      <Pending error={q.error} />
    );
  const r = q.data;
  const f = figures(r);
  const phrase = phraseOf(range.label, hours, r.since);
  const shapes = Object.entries(r.query_shapes).sort((a, b) => b[1] - a[1]);
  const actions = Object.entries(r.actions).sort((a, b) => b[1] - a[1]);
  const codes = Object.entries(r.status_codes).sort((a, b) => b[1] - a[1]);
  const failures = Object.entries(r.upstream_errors).sort((a, b) => b[1] - a[1]);
  const lines = (status: string | undefined) => logs({ from: Date.parse(r.since), to: q.dataUpdatedAt, status, host: r.host });
  return (
    <Page
      title={`${r.method} ${r.host}${r.template}`}
      actions={
        <>
          <RangeSelect value={range.key} onChange={range.pick} />
          <Investigate target={{ route_id: r.id }} name={`${r.method} ${r.host}${r.template}`} />
          {can('config.write') && (
            <Button variant="primary" onClick={() => setAdding(true)}>
              Add rule for this route
            </Button>
          )}
          {can('routes.manage') && (
            <ConfirmButton
              variant="danger"
              title="Delete this route?"
              action="Delete route"
              disabled={del.isPending}
              onConfirm={() => del.mutate()}
              confirm="Its counts and history are deleted. If it still gets traffic, it is collected again from new requests."
            >
              Delete
            </ConfirmButton>
          )}
        </>
      }
    >
      <p className="-mt-3">
        <Link to="/routes" className="text-sm text-body underline">
          All routes
        </Link>
      </p>
      <ErrorBox error={del.error} />
      {adding && <AddRule id={r.id} onClose={() => setAdding(false)} />}
      {r.errors_only && (
        <Notice tone="amber">
          Every answer to this route so far has been an error, such as a rate limit, a refused token or a 404. It is kept apart from other routes, under its own limit, until it serves an
          answer that isn't, so a scanner's guesses can't push real routes out.
        </Notice>
      )}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Figure label="Requests" value={`${r.estimated > 0 ? '≈ ' : ''}${count(r.requests)}`} note={phrase} />
        <Figure label="5xx" value={rate(f.errors, r.requests)} note={`${count(f.errors)} requests`} tone={f.errors ? 'red' : undefined} />
        <Figure label="Rate limited" value={rate(f.limited, r.requests)} note={`${count(f.limited)} requests`} tone={f.limited ? 'amber' : undefined} />
        <Figure label="Latency" value={ms(r.p95_ms)} note={`p95; p50 ${ms(r.p50_ms)}`} />
      </div>
      <p className="text-sm text-body">
        First seen {when(r.first_seen)}, last seen <time title={when(r.last_seen)}>{ago(r.last_seen)}</time>.{' '}
        {r.estimated > 0
          ? `Counts are estimates: ${count(r.estimated)} of these requests were counted from sampled access lines, each standing for the share of allowed requests the edge logs. Refused requests and 5xx are exact.`
          : 'Counts are exact for what the edges logged.'}
      </p>
      {can('config.read') && <TrafficFlow id={r.id} r={r} />}
      <Card title={`Requests per hour, ${phrase}`}>
        <HourBars r={r} hours={hours} marks={marks} />
      </Card>
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="flex flex-col gap-2">
          <Title info="The query keys requests sent, never their values. Keys that look like tokens or email addresses show as {token}.">Query shapes</Title>
          <Table head={['Keys', 'Share']} num={[1]} empty="No requests in this range.">
            {shapes.map(([s, n]) => (
              <tr key={s}>
                <td>
                  <span className="flex flex-wrap gap-1">
                    <QueryKeys shape={s} />
                  </span>
                </td>
                <td className="text-right tabular-nums">{rate(n, r.requests)}</td>
              </tr>
            ))}
          </Table>
        </div>
        <div className="flex flex-col gap-2">
          <Title info="What the edge did with each request, from its access log.">Outcomes</Title>
          <Table head={['Outcome', 'Requests', 'Share']} num={[1, 2]} empty="No requests in this range.">
            {actions.map(([d, n]) => (
              <tr key={d}>
                <td>{actionName(d)}</td>
                <td className="text-right tabular-nums">{count(n)}</td>
                <td className="text-right tabular-nums">{rate(n, r.requests)}</td>
              </tr>
            ))}
          </Table>
        </div>
        <div className="flex flex-col gap-2">
          <Title info="The status code of each answer, from the edge or the upstream, from the access log.">Answers by code</Title>
          <Table head={['Status', 'Requests', 'Share']} num={[1, 2]} empty="No requests in this range.">
            {codes.map(([c, n]) => (
              <tr key={c}>
                <td className="tabular-nums">
                  <LogLink href={lines(statusOf(c))}>{codeName(c)}</LogLink>
                </td>
                {/* Only allowed answers below 500 are sampled. A 4xx can be the edge's exact refusal or a sampled upstream answer, so any code below 500 may include estimates. */}
                <td className="text-right tabular-nums">
                  {r.estimated > 0 && Number(c) < 500 && <span title="Includes estimates from sampled access logs">≈ </span>}
                  {count(n)}
                </td>
                <td className="text-right tabular-nums">{rate(n, r.requests)}</td>
              </tr>
            ))}
          </Table>
        </div>
        <div className="flex flex-col gap-2">
          <Title info="Why the edge could not get an answer from the upstream for this route, from the access log. Each is a 502 the edge sent, or 504 when the upstream took too long.">
            Upstream failures
          </Title>
          <Table head={['Cause', 'Requests', 'Share']} num={[1, 2]} empty="The edge reached the upstream every time in this range.">
            {failures.map(([c, n]) => (
              <tr key={c}>
                <td>
                  <LogLink href={lines(causeStatus(c))}>{causeWords[c] ?? c}</LogLink>
                </td>
                <td className="text-right tabular-nums">{count(n)}</td>
                <td className="text-right tabular-nums">{rate(n, r.requests)}</td>
              </tr>
            ))}
          </Table>
        </div>
      </div>
    </Page>
  );
}

function Figure({ label, value, note, tone }: { label: string; value: string; note: string; tone?: 'red' | 'amber' | undefined }) {
  const color = tone === 'red' ? 'text-danger' : tone === 'amber' ? 'text-warning' : 'text-heading';
  return (
    <div className="rounded-card bg-panel p-4 shadow-card">
      <p className="eyebrow text-body">{label}</p>
      <p className={`text-2xl font-semibold tabular-nums ${color}`}>{value}</p>
      <p className="text-sm text-body">{note}</p>
    </div>
  );
}

// AddRule picks the phase a new rule for the route goes in; the rule editor
// starts it with a condition that matches the route.
function AddRule({ id, onClose }: { id: number; onClose: () => void }) {
  const kinds = [
    ['config', 'Access rule', 'Set auth, CORS, upstream timeout or body limit for this route.'],
    ['rate_limit', 'Rate limit rule', 'Limit how often clients can call this route.'],
    ['request_headers', 'Header rule', 'Change the headers this route’s upstream receives.'],
  ] as const;
  return (
    <Modal title="Add a rule for this route" onClose={onClose}>
      <ul className="flex flex-col gap-2">
        {kinds.map(([phase, title, about]) => (
          <li key={phase}>
            <button type="button" className="w-full rounded-control p-3 text-left shadow-field hover:bg-soft" onClick={() => (onClose(), navigate(`/rules/${phase}/?route=${id}`))}>
              <span className="block font-medium text-heading">{title}</span>
              <span className="block text-sm text-body">{about}</span>
            </button>
          </li>
        ))}
      </ul>
      <div className="mt-4 flex justify-end">
        <Button data-autofocus onClick={onClose}>
          Cancel
        </Button>
      </div>
    </Modal>
  );
}

// HourBars draws requests per hour, with 5xx and rate limited on top, so a
// spike shows what it was. Ranges over a week draw a bar per day, ending
// with the hour in progress; the oldest hours short of a day are left out.
function HourBars({ r, hours, marks }: { r: RouteDetailData; hours: number; marks: Mark[] }) {
  const per = hours > 168 ? 24 : 1;
  const n = Math.floor(hours / per);
  const start = Date.parse(r.since) + (hours % per) * 3600_000;
  const [more, setMore] = useState(0);
  const bars = Array.from({ length: n }, (_, i) => ({
    t: start + i * per * 3600_000,
    requests: 0,
    errors: 0,
    limited: 0,
  }));
  for (const p of r.series) {
    const b = bars[Math.floor((Date.parse(p.hour) - start) / (per * 3600_000))];
    if (!b) continue;
    b.requests += p.requests;
    b.errors += p.status[5] ?? 0;
    b.limited += p.actions.rate_limited ?? 0;
  }
  const max = Math.max(1, ...bars.map((b) => b.requests));
  const label = (t: number) => new Date(t).toLocaleString([], per === 24 ? { month: 'short', day: 'numeric' } : { month: 'short', day: 'numeric', hour: 'numeric' });
  return (
    <figure className="flex flex-col gap-2">
      <figcaption className="eyebrow flex flex-wrap justify-between gap-2 text-body">
        <span>
          Peak {count(max)} per {per === 24 ? 'day' : 'hour'}
        </span>
        <span className="flex flex-wrap gap-3">
          <Key className="bg-heading/75">Other</Key>
          <Key className="bg-warning">Rate limited</Key>
          <Key className="bg-danger">5xx</Key>
          {marks.length > 0 && <MarkKeys more={more} />}
        </span>
      </figcaption>
      <Markers marks={marks} from={start} to={start + n * per * 3600_000} reach="h-[8.5rem]" onMore={setMore} />
      <ol aria-label={`Requests per ${per === 24 ? 'day' : 'hour'}`} className="flex h-32 items-end gap-px border-b border-line">
        {bars.map((b) => {
          const rest = Math.max(0, b.requests - b.errors - b.limited);
          const h = (x: number) => `${(100 * x) / max}%`;
          const text = `${label(b.t)}: ${count(b.requests)} requests, ${count(b.limited)} rate limited, ${count(b.errors)} 5xx`;
          return (
            <li key={b.t} title={text} className="flex h-full min-w-0 flex-1 flex-col justify-end">
              <span className="sr-only">{text}</span>
              <span aria-hidden className="bg-heading/75" style={{ height: h(rest) }} />
              <span aria-hidden className="bg-warning" style={{ height: h(b.limited) }} />
              <span aria-hidden className="bg-danger" style={{ height: h(b.errors) }} />
            </li>
          );
        })}
      </ol>
      <div className="eyebrow flex justify-between text-body">
        <span>{label(start)}</span>
        <span>{label(bars[bars.length - 1]!.t)}</span>
      </div>
    </figure>
  );
}

// --- What happens to the traffic ---

type Mode = 'published' | 'canary' | 'draft';

// TrafficFlow walks a sample request of the route through the edge's steps,
// in the order the edge runs them, using the edge's own simulation. Each
// step says what it does to this route and what the logs show it did.
function TrafficFlow({ id, r }: { id: number; r: RouteDetailData }) {
  const [mode, setMode] = useState<Mode>('published');
  // During a canary its version serves part of the traffic, so it is one
  // of the policies to show.
  const canary = useVersions().data?.find((x) => x.status === 'canary')?.version;
  const shown = mode === 'canary' && !canary ? 'published' : mode;
  const flow = useQuery({
    queryKey: ['route-flow', id, shown, canary],
    queryFn: () => api<Flow>('GET', `/api/observed-routes/${id}/flow${shown === 'draft' ? '?version=draft' : shown === 'canary' ? `?version=${canary}` : ''}`),
  });
  const v = flow.data?.version;
  const config = useQuery({
    queryKey: shown === 'draft' ? ['route-flow-draft'] : ['version', v],
    // The whole response is cached: other pages read ['version', v] as a VersionDetail.
    queryFn: () => (shown === 'draft' ? api<Draft>('GET', '/api/draft') : api<VersionDetail>('GET', `/api/versions/${v}`)),
    select: (d: Draft | VersionDetail) => d.config,
    enabled: !!flow.data && (shown === 'draft' || v != null),
  });
  return (
    <Card
      title="What happens to this traffic"
      info="The edge's own simulation runs on a sample request for this route, with each placeholder filled in and the commonest query shape. Rules that depend on something only a request carries, such as a header or the client's country, are marked as depending on it."
    >
      <div role="group" aria-label="Policy to show" className="mb-4 inline-flex rounded-control shadow-field">
        {(canary ? (['published', 'canary', 'draft'] as const) : (['published', 'draft'] as const)).map((m) => (
          <button
            key={m}
            type="button"
            aria-pressed={shown === m}
            onClick={() => setMode(m)}
            className="px-3 py-1.5 text-sm first:rounded-l-control last:rounded-r-control aria-pressed:bg-brand aria-pressed:text-on-brand"
          >
            {m === 'published' ? `Live policy${shown === 'published' && v ? ` (v${v})` : ''}` : m === 'canary' ? `Canary (v${canary})` : 'Saved draft'}
          </button>
        ))}
      </div>
      {!flow.data || !config.data ? <Pending error={flow.error ?? config.error} /> : <Steps flow={flow.data} config={config.data} r={r} />}
    </Card>
  );
}

const ruleLink = (phase: string, id: string) => `/rules/${phase}/${encodeURIComponent(id)}`;

// Matches lists the rules of one phase that can apply to the route, with
// the ones that never do behind a toggle.
function Matches({
  phase,
  matches,
  describe,
  observed,
  verb = 'matched',
  approx,
  logged,
  loggedVerb,
}: {
  phase: string;
  matches: RuleMatch[];
  describe: (id: string) => string;
  observed?: Record<string, number>;
  verb?: string;
  // approx marks counts that include estimates from sampled lines.
  approx?: boolean;
  // logged counts requests a log-only rule let through. Those lines are
  // always written, so the counts are exact.
  logged?: Record<string, number>;
  loggedVerb?: string;
}) {
  const [all, setAll] = useState(false);
  const shown = matches.filter((m) => all || m.match !== 'never');
  const never = matches.length - matches.filter((m) => m.match !== 'never').length;
  if (matches.length === 0) return <p className="text-sm text-body">No rules in this phase.</p>;
  return (
    <div className="flex flex-col gap-1.5">
      {shown.length === 0 && <p className="text-sm text-body">None of the {matches.length} rules apply to this route.</p>}
      <ul className="flex flex-col gap-1.5">
        {shown.map((m) => (
          <li key={m.id} className="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-sm">
            <Badge tone={m.match === 'always' ? 'green' : m.match === 'depends' ? 'amber' : 'slate'}>
              {m.match === 'always' ? 'Always' : m.match === 'never' ? 'Never' : `Depends on ${m.depends_on?.join(', ')}`}
            </Badge>
            <Link to={ruleLink(phase, m.id)} className="font-mono break-all text-heading underline">
              {m.id}
            </Link>
            <span className="text-body">{describe(m.id)}</span>
            {observed?.[m.id] ? (
              <span className="text-body">
                · {verb} {approx && '≈ '}
                {count(observed[m.id]!)} requests
              </span>
            ) : null}
            {logged?.[m.id] ? (
              <span className="text-body">
                · {count(logged[m.id]!)} requests {loggedVerb}
              </span>
            ) : null}
          </li>
        ))}
      </ul>
      {never > 0 && (
        <button type="button" className="self-start text-sm text-body underline" onClick={() => setAll(!all)}>
          {all ? 'Hide rules that never apply' : `Show ${never} ${never === 1 ? 'rule that never applies' : 'rules that never apply'}`}
        </button>
      )}
    </div>
  );
}

function Steps({ flow, config, r }: { flow: Flow; config: Config; r: RouteDetailData }) {
  const s = flow.result.settings;
  const find = (list: Rule[] | null, id: string) => list?.find((x) => x.id === id);
  // Each rule in the words the Rules page uses for it.
  const describe = (list: Rule[] | null) => (id: string) => {
    const x = find(list, id);
    return x ? summary(x) : '';
  };
  const rejected = flow.result.rejected;
  // The server names the rule from the snapshot it simulated, so a draft saved after this flow was fetched can't change which rule is named.
  const blockRule = flow.block_rule;
  const blocker = blockRule ? (
    <Link to={ruleLink('config', blockRule)} className="font-mono break-all text-heading underline">
      {blockRule}
    </Link>
  ) : (
    'an access rule'
  );
  const listed = Array.isArray(config.global.client_allowlist) && config.global.client_allowlist.length > 0;
  const d = r.actions;
  const loggedHere = blockRule ? r.logged_rules[blockRule] : undefined;
  const share = (n: number | undefined) => (n ? `${count(n)} requests (${rate(n, r.requests)})` : undefined);
  const sample = `${flow.sample.method ?? 'GET'} ${flow.sample.host}${flow.sample.path}`;

  const steps: {
    title: string;
    body: ReactNode;
    seen?: string | undefined;
    // What the sample lacks when the simulation refuses it at this step.
    stop?: string | undefined;
  }[] = [
    {
      title: 'A request arrives',
      body: (
        <>
          Shown for a request like <code className="break-all">{sample}</code>.
        </>
      ),
    },
    {
      title: 'Access rules choose the settings',
      body: (
        <div className="flex flex-col gap-2">
          <Matches phase="config" matches={flow.rules.config} describe={describe(config.config_rules)} observed={r.config_rules} approx={r.estimated > 0} logged={r.logged_rules} loggedVerb="logged instead of blocked" />
          {listed &&
            (flow.result.allowlist ? (
              <Notice tone="amber">
                The sample client IP is on the trusted client allowlist ({flow.result.allowlist}), so this sample skips blocking by access rules and rate limits and needs no JWT. Header rules, CORS and the backstop still apply.
              </Notice>
            ) : (
              <p className="text-sm text-body">
                The policy has a trusted client allowlist. Clients on it skip blocking by access rules and rate limits and need no JWT. The sample client IP is not on it, so this shows ordinary traffic.
              </p>
            ))}
          <p className="text-sm text-body">
            Result: waiting up to {s.upstream_timeout || 'the default'} for the upstream, body limit{' '}
            {bytes(s.body_limit)}
            {s.cors_policy ? `, CORS policy ${s.cors_policy}` : ''}
            {s.locale ? ', locale detected' : ''}.
          </p>
        </div>
      ),
    },
    {
      title: 'Block',
      body:
        s.block === 'block' ? (
          <>
            Access rule {blocker} answers this request with 403
            {s.ban ? ` and bans the client IP on every edge for ${s.ban.replace(/(\D)0s$/, '$1').replace(/(\D)0m$/, '$1')}, on every host` : ''}.
          </>
        ) : s.block === 'log' ? (
          <>Access rule {blocker} only logs: the request goes on to the next steps.</>
        ) : flow.result.allowlist ? (
          'Not blocked: the sample client IP is on the trusted client allowlist.'
        ) : (
          'Not blocked: no access rule that matches the sample sets block.'
        ),
      seen: [share(d.blocked) && `${share(d.blocked)} were blocked`, share(d.banned) && `${share(d.banned)} were refused because the client IP was banned`, share(loggedHere) && `${share(loggedHere)} were logged instead of blocked by ${blockRule}`].filter(Boolean).join('; ') || undefined,
    },
    {
      title: 'Backstop',
      body: 'Each client IP gets a fixed allowance per second on each edge, before anything costly runs.',
      seen: share(d.backstop) && `${share(d.backstop)} were over it`,
    },
    {
      title: 'CORS preflight',
      body: s.cors_policy
        ? `An OPTIONS preflight is answered by the edge with CORS policy ${s.cors_policy}; it never reaches the upstream.`
        : 'No CORS policy applies, so a preflight is forwarded to the upstream like any request.',
    },
    {
      title: 'Authentication',
      body:
        s.auth_mode === 'required'
          ? `A valid token is required${s.accepted.length ? ` from ${s.accepted.join(', ')}` : ''}. Requests without one are refused.`
          : s.auth_mode === 'optional'
            ? `A token is checked when one is sent${s.accepted.length ? ` (from ${s.accepted.join(', ')})` : ''}; requests without one go through.`
            : 'No token is checked.',
      seen: share(d.auth) && `${share(d.auth)} were refused for a missing or invalid token`,
      stop: rejected === 'auth' ? 'a token' : undefined,
    },
    {
      title: 'Rate limits',
      body: (
        <div className="flex flex-col gap-2">
          <Matches phase="rate_limit" matches={flow.rules.rate_limit} describe={describe(config.rate_limit_rules)} observed={r.rate_limit_rules} verb="blocked" logged={r.logged_rules} loggedVerb="logged instead of limited" />
          {flow.result.rate_limit_capped && <Notice tone="amber">More rules match than the edge checks for one request; the extra ones are skipped.</Notice>}
        </div>
      ),
      seen: share(d.rate_limited) && `${share(d.rate_limited)} were blocked by a rate limit`,
      stop: rejected === 'rate_limit_key' ? 'a part of a rate limit key' : undefined,
    },
    {
      title: 'Header rules shape what the upstream receives',
      body: <Matches phase="request_headers" matches={flow.rules.request_headers} describe={describe(config.request_header_rules)} />,
    },
    {
      title: 'Upstream',
      body: (
        <>
          Forwarded to the edge&apos;s upstream, the load balancer or gateway that routes this host.
        </>
      ),
      seen: `Answers: ${
        [
          ['2xx', r.status[2]],
          ['3xx', r.status[3]],
          ['4xx', r.status[4]],
          ['5xx', r.status[5]],
        ]
          .filter(([, n]) => n)
          .map(([c, n]) => `${rate(Number(n), r.requests)} ${String(c)}`)
          .join(', ') || 'none in this range'
      }`,
    },
  ];
  // The sample carries no token or claims, so a refusal for a missing token
  // or key part is noted on its step and the later steps still show: real
  // traffic on the route usually carries them. A block ends the flow at its
  // own step; any other refusal ends it at the first.
  const stopAt = rejected === 'blocked' ? steps.findIndex((x) => x.title === 'Block') : rejected && !steps.some((x) => x.stop) ? 0 : -1;
  return (
    <ol className="flex flex-col">
      {(stopAt >= 0 ? steps.slice(0, stopAt + 1) : steps).map((step, i, list) => (
        <li key={step.title} className="relative flex gap-4 pb-5 last:pb-0">
          {i < list.length - 1 && <span aria-hidden className="absolute top-8 bottom-0 left-[15px] w-px bg-line" />}
          <span aria-hidden className="z-10 grid size-8 shrink-0 place-items-center rounded-full bg-soft text-sm font-semibold text-heading shadow-field">
            {i + 1}
          </span>
          <div className="flex min-w-0 flex-1 flex-col gap-1.5 pt-1">
            <h3 className="font-medium text-heading">{step.title}</h3>
            <div className="text-sm text-body">{step.body}</div>
            {step.seen && <p className="text-sm text-heading">Logged: {step.seen}.</p>}
            {step.stop && <Notice tone="amber">This sample request has no {step.stop}, so it stops here. Requests that carry one go on to the next steps.</Notice>}
          </div>
        </li>
      ))}
      {stopAt >= 0 && (
        <li className="ml-12">
          <Notice tone="amber">This sample request stops here: {actionName(rejected!)}.</Notice>
        </li>
      )}
    </ol>
  );
}

const bytes = (n: number) => (n >= 1 << 20 ? `${n / (1 << 20)} MiB` : n >= 1024 ? `${n / 1024} KiB` : `${n} bytes`);
