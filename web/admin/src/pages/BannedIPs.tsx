import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { type ReactNode, useState } from 'react';
import { api, type Config, type Json, Problem, type Rule, useCan, type VersionDetail } from '../api';
import { useOptionalDraft } from '../draft';
import { ruleLink, rulesOf } from '../phases';
import { Amount, Labeled, spanUnits, toMillis } from '../RuleForms';
import { Link, navigate, useSearch } from '../router';
import { useVersions } from './Publish';
import { Sentence, useDescribed } from './RulePage';
import { ago, Badge, Button, Card, ConfirmButton, day, ErrorBox, Input, Notice, Page, Pending, plural, Table, useNow, when, who } from '../ui';

// Banned IPs: who the edges refuse, why and until when, and one page per
// address to decide on it. Every state and reason comes from admin.

interface TrapBan {
  edge: string;
  rule: string;
  host: string;
  path: string;
  country: string;
  asn: number;
  user_agent: string;
  tripped_at: string;
  ends_at: string;
  lifted_at: string | null;
  in_force: boolean;
  run_at: string;
  first_at: string;
  times: number;
}

interface ManualBan {
  reason: string;
  created_by: string;
  created_at: string;
  updated_by: string | null;
  updated_at: string | null;
  ends_at: string;
}

interface Ban {
  ip: string;
  state: 'in_force' | 'not_in_force' | 'lifting' | 'ended';
  why_not?: 'no_policy' | 'kill_switch' | 'allowlisted' | 'exempt' | 'rule_gone' | 'rule_no_ban';
  only?: 'active' | 'canary';
  last_at: string;
  ends_at: string;
  trap: TrapBan | null;
  manual: ManualBan | null;
}

interface Details {
  ip: string;
  ban: Ban | null;
  exempt: string[];
  own: boolean;
  lists: { id: number; name: string; prefix: string; used_by?: string[] }[];
  crawlers: string[];
  edges: TrapBan[];
  max_length: string;
}

const pageOf = (ip: string) => `/banned-ips/${encodeURIComponent(ip)}`;
const running = (b: Ban) => b.state === 'in_force' || b.state === 'not_in_force';

const reasons = {
  no_policy: 'no policy is published',
  kill_switch: 'the kill switch for blocking is on',
  allowlisted: 'the address is on the trusted client allowlist',
  exempt: 'a part of the policy your role can’t read lets it through',
  rule_gone: 'its rule is not in the live version',
  rule_no_ban: 'its rule no longer bans',
};

const badges = {
  in_force: ['red', 'In force'],
  not_in_force: ['amber', 'Not in force'],
  lifting: ['amber', 'Lifted'],
  ended: ['slate', 'Ended'],
} as const;

// meaning says what the state does to the client now. Other rules can still
// refuse a client that a ban lets through.
function meaning(b: Ban) {
  if (b.state === 'in_force') return b.only === 'canary' ? 'Refused only on the canary version' : b.only === 'active' ? 'Refused, except on the canary version' : 'Its requests are refused';
  if (b.state === 'not_in_force') return `This ban is not refusing its requests: ${reasons[b.why_not ?? 'rule_gone']}`;
  return b.state === 'lifting' ? 'Edges stop refusing it within a few seconds' : 'No longer refused by this ban';
}

function State({ b }: { b: Ban }) {
  const [tone, label] = badges[b.state];
  return (
    <div className="flex flex-col items-start gap-1">
      <Badge tone={tone}>{label}</Badge>
      <span className="text-body">{meaning(b)}</span>
    </div>
  );
}

// Sent is text the client chose. It is never a link, and characters that are
// invisible or reorder text are written out, so it can't pose as other text.
function Sent({ children }: { children: string }) {
  return <bdi className="font-mono wrap-anywhere text-heading">{children.replace(/[\p{Cc}\p{Cf}]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`)}</bdi>;
}

function useLift(ip: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api('POST', '/api/bans/lift', { ip }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['bans'] }),
  });
}

function LiftButton({ b, lift }: { b: Ban; lift: { mutate: () => void; isPending: boolean } }) {
  return (
    <ConfirmButton
      variant="danger"
      title={`Lift the ban on ${b.ip}?`}
      action="Lift ban"
      disabled={lift.isPending}
      confirm={
        <>
          The ban on {b.ip} ends on every edge within a few seconds. Other rules still apply{b.trap && `, and ${b.ip} is banned again if it trips a rule that bans`}.
        </>
      }
      onConfirm={() => lift.mutate()}
    >
      Lift ban
    </ConfirmButton>
  );
}

function Row({ b, canManage }: { b: Ban; canManage: boolean }) {
  const lift = useLift(b.ip);
  return (
    <tr className="align-top">
      <td className="max-md:min-w-32 max-md:whitespace-normal">
        <Link to={pageOf(b.ip)} className="font-mono wrap-anywhere text-heading underline">
          {b.ip}
        </Link>
      </td>
      <td className="min-w-36 whitespace-normal">
        <State b={b} />
      </td>
      <td className="min-w-28 whitespace-normal">
        <div className="flex flex-col gap-1">
          {b.manual && (
            <span className="wrap-anywhere">
              {who(b.manual.created_by)} banned it: {b.manual.reason}
            </span>
          )}
          {b.trap && (
            <span>
              Rule <span className="font-mono wrap-anywhere">{b.trap.rule}</span>, tripped on <Sent>{b.trap.host + b.trap.path}</Sent>
            </span>
          )}
        </div>
      </td>
      <td className="min-w-28 md:min-w-36 xl:min-w-60 whitespace-normal">
        <div className="flex flex-col gap-1">
          <span title={when(b.last_at)}>Last tripped or set {ago(b.last_at)}</span>
          <span>
            {running(b) ? 'Ends' : 'Ended'} {when(b.ends_at)}
          </span>
        </div>
      </td>
      <td>
        {canManage && running(b) && <LiftButton b={b} lift={lift} />}
        {lift.error && (
          <div className="whitespace-normal">
            <ErrorBox error={lift.error} />
          </div>
        )}
      </td>
    </tr>
  );
}

const states = [
  ['', 'Running, or lifted a moment ago'],
  ['in_force', 'In force'],
  ['not_in_force', 'Not in force'],
  ['ended', 'Ended in the last week'],
] as const;
const setters = [
  ['', 'A rule or a person'],
  ['rule', 'A rule'],
  ['person', 'A person'],
] as const;

export function BannedIPs() {
  const canManage = useCan()('ip_lists.manage');
  const [search, set] = useSearch();
  const [text, setText] = useState(search.get('q') ?? '');
  const [ip, setIP] = useState('');
  const params = new URLSearchParams();
  for (const k of ['state', 'by', 'q']) if (search.get(k)) params.set(k, search.get(k)!);
  const query = params.toString();
  const q = useInfiniteQuery({
    queryKey: ['bans', 'list', query],
    initialPageParam: '',
    queryFn: ({ pageParam }) => {
      const p = new URLSearchParams(query);
      if (pageParam) p.set('before', pageParam);
      return api<Ban[]>('GET', `/api/bans${p.size ? `?${p}` : ''}`);
    },
    // The API returns 100 rows per page, newest first.
    getNextPageParam: (last) => (last.length === 100 ? `${last.at(-1)!.last_at},${last.at(-1)!.ip}` : undefined),
    refetchInterval: 30_000,
  });
  const rows = q.data?.pages.flat() ?? [];
  return (
    <Page
      title="Banned IPs"
      info="A ban refuses every request from one address, on every host and every edge, until it ends. A rule that bans sets one when a client trips it, such as a trap on a path no real visitor opens. A person can also set one here. An IPv6 address is banned as its whole /64, shown by that range's first address."
    >
      <p className="max-w-prose text-body">
        Addresses the edges refuse for a time, because they tripped a rule that bans or a person banned them. Open an address to see what it did and to change its ban. To block an address for good, put it in an{' '}
        <Link to="/ip-lists" className="text-heading underline">
          IP list
        </Link>{' '}
        that a blocking rule uses.
      </p>
      <Card title={canManage ? 'Check or ban an address' : 'Check an address'}>
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => (e.preventDefault(), navigate(pageOf(ip.trim())))}>
          <Input label="IP address" className="min-w-60 flex-1" placeholder="203.0.113.7" value={ip} onChange={(e) => setIP(e.target.value)} />
          <Button type="submit" disabled={!ip.trim()}>
            {canManage ? 'Check before banning' : 'Check'}
          </Button>
        </form>
      </Card>
      <form role="search" aria-label="Bans" className="flex flex-wrap items-end gap-3" onSubmit={(e) => (e.preventDefault(), set({ q: text.trim() }))}>
        <Pick label="Show" value={search.get('state') ?? ''} options={states} onChange={(state) => set({ state })} />
        <Pick label="Set by" value={search.get('by') ?? ''} options={setters} onChange={(by) => set({ by })} />
        <Input label="Address, rule or reason" className="min-w-60 flex-1" value={text} maxLength={200} onChange={(e) => setText(e.target.value)} />
        <Button type="submit">Search</Button>
      </form>
      <ErrorBox error={q.error} />
      {!q.data && !q.error && <Pending error={undefined} />}
      {q.data && (
        <Table head={['Address', 'Status', 'Why', 'When', '']} empty={query ? 'No ban matches these filters.' : 'No address is banned.'}>
          {rows.map((b) => (
            <Row key={b.ip} b={b} canManage={canManage} />
          ))}
        </Table>
      )}
      {q.hasNextPage && (
        <div>
          <Button disabled={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
            Show more
          </Button>
        </div>
      )}
    </Page>
  );
}

function Pick({ label, value, options, onChange }: { label: string; value: string; options: readonly (readonly [string, string])[]; onChange: (v: string) => void }) {
  return (
    <label className="flex flex-col gap-1 text-sm">
      <span className="font-medium text-heading">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map(([v, words]) => (
          <option key={v} value={v}>
            {words}
          </option>
        ))}
      </select>
    </label>
  );
}

// Facts is a list of names and values that stacks on a phone.
function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[max-content_1fr]">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="font-medium text-heading">{k}</dt>
          <dd className="mb-2 min-w-0 wrap-anywhere text-body sm:mb-0">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function BannedIP({ ip }: { ip: string }) {
  const can = useCan();
  const canManage = can('ip_lists.manage');
  const [changing, setChanging] = useState(false);
  const [saved, setSaved] = useState('');
  const q = useQuery({ queryKey: ['bans', 'one', ip], queryFn: () => api<Details>('GET', `/api/bans/${encodeURIComponent(ip)}`), refetchInterval: 30_000 });
  const lift = useLift(q.data?.ip ?? ip);
  const d = q.data;
  const b = d?.ban ?? null;
  // A suspended rule's ban can't be changed, only replaced by a person's.
  const changeable = !!b && (b.state === 'in_force' || (b.state === 'not_in_force' && !!b.manual));
  // A refetch can find the ban ended while its form is open.
  const editing = changing && changeable;
  const form = d && canManage && (
    <BanForm
      d={d}
      change={editing ? b : null}
      onClose={() => setChanging(false)}
      onSaved={(end) => {
        setChanging(false);
        setSaved(`Saved. The ban ends ${when(end)}. Edges apply it within a few seconds. Admin does not hear back from each edge, so this page can't confirm it.`);
        window.scrollTo(0, 0);
      }}
    />
  );
  return (
    <Page
      title={d?.ip ?? ip}
      actions={
        d &&
        canManage && (
          <>
            {changeable && !editing && <Button onClick={() => (setSaved(''), setChanging(true))}>Change ban</Button>}
            {b && running(b) && <LiftButton b={b} lift={{ isPending: lift.isPending, mutate: () => (setSaved(''), setChanging(false), lift.mutate()) }} />}
          </>
        )
      }
    >
      <Link to="/banned-ips" className="text-sm text-body underline">
        All banned IPs
      </Link>
      <ErrorBox error={lift.error} />
      {!d && <Pending error={q.error} />}
      {d && (
        <>
          <Now d={d} />
          {saved && <Notice>{saved}</Notice>}
          {editing && form}
          {b && <Why b={b} />}
          <Known d={d} />
          {/* Below what is known, which decides whether to ban at all. */}
          {!changeable && form}
          {d.edges.length > 0 && <Edges rows={d.edges} />}
          {can('audit.read') && <History ip={d.ip} />}
        </>
      )}
    </Page>
  );
}

function Now({ d }: { d: Details }) {
  const b = d.ban;
  const range = d.ip.includes(':') && 'It covers every address in this /64.';
  if (!b)
    return (
      <Card title="Now">
        <p className="text-body">No ban on this address in the last week. {range && 'A ban would cover every address in this /64.'}</p>
      </Card>
    );
  return (
    <Card title="Now">
      <div className="flex flex-col gap-3 text-sm">
        <State b={b} />
        <p className="text-body">
          {running(b) ? (
            <>
              Ends {when(b.ends_at)}, {ago(b.ends_at)}, unless a person changes it{b.trap && ' or the client trips a rule that bans'}. {range}
            </>
          ) : (
            <>Ended {when(b.ends_at)}.</>
          )}
        </p>
        {b.state === 'in_force' && d.exempt.length > 0 && <p className="text-body">Some of its requests can get through, because it matches {d.exempt.join(', ')}.</p>}
        {b.state === 'in_force' && <p className="text-body">Refused requests get a 403, for everyone who shares the address, such as an office or a mobile network.</p>}
        {b.state === 'not_in_force' && b.trap && !b.manual && <p className="text-body">It applies again if the policy changes back before the ban ends. Lift it to rule that out.</p>}
      </div>
    </Card>
  );
}

const shortcuts = [
  ['1h', '1 hour'],
  ['24h', '24 hours'],
  ['168h', '7 days'],
  ['720h', '30 days'],
] as const;

// spanWords writes a span in its largest whole unit: "30 days".
const spanWords = (ms: number) => {
  const [, words, size] = spanUnits.find(([, , n]) => ms % n === 0) ?? spanUnits.at(-1)!;
  return plural(Math.floor(ms / size), words.slice(0, -1));
};

// BanForm bans an address or changes its ban. The rest of the page, which is
// what admin knows about the address, stays in view.
function BanForm({ d, change, onClose, onSaved }: { d: Details; change: Ban | null; onClose: () => void; onSaved: (end: string) => void }) {
  const qc = useQueryClient();
  const now = useNow(10_000);
  const keep = !!change?.manual;
  const [picked, setEnds] = useState(keep ? 'keep' : 'for');
  // The person's ban may end while the form is open: no end is left to keep.
  const ends = picked === 'keep' && !keep ? 'for' : picked;
  const [span, setSpan] = useState<Json>();
  // A shortcut remounts the number, so it opens on the shortcut's own unit.
  const [picks, setPicks] = useState(0);
  const [at, setAt] = useState('');
  const [reason, setReason] = useState(change?.manual?.reason ?? '');
  const longest = toMillis(d.max_length)!;
  // How long from now the ban would run; undefined until the person says.
  const left = ends === 'for' ? (typeof span === 'string' ? toMillis(span) : undefined) : at ? Date.parse(at) - now : undefined;
  const bad = ends !== 'keep' && left !== undefined && !(left >= 60_000 && left <= longest);
  const end = ends === 'keep' ? change!.manual!.ends_at : left !== undefined && !bad ? new Date(now + left).toISOString() : undefined;
  const save = useMutation({
    mutationFn: () => api<{ ends_at: string }>(change ? 'PATCH' : 'POST', '/api/bans', { ip: d.ip, reason: reason.trim(), ...(ends === 'for' && { duration: span }), ...(ends === 'at' && { ends_at: new Date(at).toISOString() }) }),
    onSuccess: async (r) => {
      await qc.invalidateQueries({ queryKey: ['bans'] });
      onSaved(r.ends_at);
    },
    // Someone else changed the ban first: show it as it is now.
    onError: (e) => e instanceof Problem && (e.status === 409 || e.status === 404) && qc.invalidateQueries({ queryKey: ['bans'] }),
  });
  const title = change ? 'Change this ban' : 'Ban this address';
  if (!change && (d.own || d.exempt.length > 0))
    return (
      <Card title={title}>
        <p className="text-body">This address can’t be banned, because {d.own ? 'it is the address you are using now' : `it matches ${d.exempt.join(', ')}`}.</p>
      </Card>
    );
  return (
    <Card title={title}>
      <form className="flex flex-col gap-4" onSubmit={(e) => (e.preventDefault(), save.mutate())}>
        {d.crawlers.length > 0 && <Notice tone="amber">This address belongs to a verified crawler. A ban also stops that crawler.</Notice>}
        {change?.trap?.in_force && ends !== 'keep' && <p className="text-sm text-body">The end you set replaces the rule’s. The client is banned again, for the rule’s time, if it trips the rule after you save.</p>}
        <div className="flex">
          <Pick
            label="The ban ends"
            value={ends}
            options={[...(keep ? [['keep', 'When it does now'] as const] : []), ['for', 'After a length of time'], ['at', 'At a date and time']]}
            onChange={setEnds}
          />
        </div>
        {ends === 'for' && (
          <>
            <Labeled label={change ? 'New length, from now' : 'Ban for'} hint={`At most ${spanWords(longest)}, the limit in Settings.`} issues={[]}>
              <Amount key={picks} value={span} units={spanUnits} fallback="h" duration onChange={setSpan} />
            </Labeled>
            <div role="group" aria-label="Common lengths" className="flex flex-wrap gap-2">
              {shortcuts
                .filter(([v]) => toMillis(v)! <= longest)
                .map(([v, words]) => (
                  <Button key={v} onClick={() => (setSpan(v), setPicks(picks + 1))}>
                    {words}
                  </Button>
                ))}
            </div>
          </>
        )}
        {ends === 'at' && <Input label="End date and time" hint={`In your time zone. At most ${spanWords(longest)} from now, the limit in Settings.`} type="datetime-local" aria-invalid={bad} value={at} onChange={(e) => setAt(e.target.value)} />}
        <p role="status" className={`text-sm ${bad ? 'text-danger' : 'text-body'}`}>
          {bad ? `Enter from 1 minute to ${spanWords(longest)} from now.` : end ? `Ends ${when(end)}` : 'Enter when the ban ends.'}
        </p>
        <Input label="Reason" hint="For the next person who opens this page. Kept in the audit log." required maxLength={200} value={reason} onChange={(e) => setReason(e.target.value)} />
        <ErrorBox error={save.error} />
        <div className="flex flex-wrap gap-2">
          <Button type="submit" variant="primary" disabled={!reason.trim() || !end || save.isPending}>
            {change ? 'Save' : `Ban ${d.ip}`}
          </Button>
          {change && <Button onClick={onClose}>Cancel</Button>}
        </div>
      </form>
    </Card>
  );
}

function Why({ b }: { b: Ban }) {
  const { trap: t, manual: m } = b;
  return (
    <Card title="Why">
      <div className="flex flex-col gap-6">
        {m && (
          <Facts
            rows={[
              ['Reason', m.reason],
              ['Banned by', `${who(m.created_by)}, ${when(m.created_at)}`],
              ...(m.updated_at ? ([['Last changed by', `${who(m.updated_by ?? '')}, ${when(m.updated_at)}`]] as [string, string][]) : []),
            ]}
          />
        )}
        {t && <Trap t={t} replaced={!!m && !t.in_force} />}
      </div>
    </Card>
  );
}

function Trap({ t, replaced }: { t: TrapBan; replaced: boolean }) {
  return (
    <div className="flex flex-col gap-3">
      {replaced && <p className="text-sm text-body">Before a person set this ban, a rule had banned the address:</p>}
      <Facts
        rows={[
          ['Rule', <RuleName key="r" id={t.rule} />],
          ['Request that last tripped it', <Sent key="p">{t.host + t.path}</Sent>],
          ['User-Agent', t.user_agent ? <Sent key="u">{t.user_agent}</Sent> : 'Not known'],
          ['Country and network', [t.country, t.asn > 0 && `AS${t.asn}`].filter(Boolean).join(', ') || 'Not known'],
          ['Last tripped', `${when(t.tripped_at)}, reported by ${t.edge}`],
          ['Banned since', when(t.run_at)],
          ['Banned by a rule', t.times > 1 ? `${plural(t.times, 'time')} since ${day(t.first_at)}` : 'Once'],
        ]}
      />
      <p className="max-w-prose text-sm text-body">
        Requests refused by the ban are not counted, so this page can’t say whether the client is still trying: search the edge access logs for the address with <code>edge.action: banned</code>. Last tripped is when a rule last set or extended the
        ban, to about a minute. Only bans since the upgrade that added this page are counted, and the count starts again after a week without one. A long path or User-Agent is cut.
      </p>
    </div>
  );
}

// RuleName is the rule and what it does in the live version, for a role that
// can read the policy.
function RuleName({ id }: { id: string }) {
  const draft = useOptionalDraft();
  const live = useVersions().data?.find((v) => v.status === 'active')?.version;
  const version = useQuery({ queryKey: ['version', live], queryFn: () => api<VersionDetail>('GET', `/api/versions/${live}`), enabled: live !== undefined });
  const rule = version.data && rulesOf(version.data.config, 'config_rules').find((r) => r.id === id);
  // The rule's page shows the draft, which can lack a live rule.
  const to = ruleLink(draft?.config, id);
  return (
    <>
      {to ? (
        <Link to={to} className="font-mono text-heading underline">
          {id}
        </Link>
      ) : (
        <span className="font-mono text-heading">{id}</span>
      )}
      {version.data && !rule && ', which is not in the live version'}
      {rule && <RuleNow key={live} config={version.data.config} rule={rule} />}
    </>
  );
}

// RuleNow words the live rule. A ban does not say which version set it, so the
// page can't tell whether the rule was the same then.
function RuleNow({ config, rule }: { config: Config; rule: Rule }) {
  const q = useDescribed(config, 'config_rules', rule);
  if (q.data && !q.data.live) return <p className="mt-2">The live version has changed. Reload the page to see what the rule does now.</p>;
  return (
    <div className="mt-2 flex flex-col gap-2">
      <p>
        What it does now, in the{' '}
        <Link to={`/versions/${q.data?.live_version ?? config.version}`} className="underline">
          live version
        </Link>
        . It may have been different when it set this ban.
      </p>
      <Sentence q={q} expires={undefined} />
    </div>
  );
}

function Known({ d }: { d: Details }) {
  return (
    <Card title="What else is known" info="Checked now against the IP lists that are on, the verified crawlers' published ranges and the live policy.">
      <Facts
        rows={[
          [
            'IP lists',
            d.lists.length === 0
              ? 'On none of the lists that are on.'
              : d.lists.map((l) => (
                  <span key={l.id} className="block">
                    {l.name} ({l.prefix}), {l.used_by?.length ? `used by ${l.used_by.join(', ')}` : 'used by no rule'}
                  </span>
                )),
          ],
          ['Verified crawler', d.crawlers.length ? `Yes, listed at ${d.crawlers.join(', ')}` : 'No'],
          ...(d.own ? ([['Your address', 'Yes, as admin sees it: a ban on it refuses you too']] as [string, string][]) : []),
          ['Exempt from bans', d.exempt.length ? `Yes, or for some requests: it matches ${d.exempt.join(', ')}` : 'No'],
        ]}
      />
    </Card>
  );
}

function Edges({ rows }: { rows: TrapBan[] }) {
  return (
    <Card title="Reported by each edge" info="The last ban each edge reported for this address, last tripped first. Every edge enforces a ban, whichever reported it.">
      <Table head={['Edge', 'Rule', 'Tripped on', 'Last tripped', 'Ends']}>
        {rows.map((t) => (
          <tr key={t.edge} className="align-top">
            <td className="min-w-28 whitespace-normal wrap-anywhere">{t.edge}</td>
            <td className="min-w-28 font-mono whitespace-normal wrap-anywhere">{t.rule}</td>
            <td className="min-w-28 whitespace-normal">
              <Sent>{t.host + t.path}</Sent>
            </td>
            <td className="min-w-28 whitespace-normal">{when(t.tripped_at)}</td>
            <td className="min-w-28 whitespace-normal">{t.lifted_at ? `Lifted ${when(t.lifted_at)}` : when(t.ends_at)}</td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}

interface Event {
  seq: number;
  occurred_at: string;
  actor: string;
  action: string;
  details: { reason?: string; ends_at?: string; after?: { reason?: string; ends_at?: string } } | null;
}

const acts: Record<string, string> = { 'ban.created': 'banned it', 'ban.updated': 'changed the ban', 'ban.lifted': 'lifted the ban' };

function History({ ip }: { ip: string }) {
  const q = useQuery({ queryKey: ['bans', 'audit', ip], queryFn: () => api<Event[]>('GET', `/api/audit?action=${Object.keys(acts).join(',')}&target=${encodeURIComponent(ip)}`) });
  if (!q.data) return <Card title="What people did"><Pending error={q.error} /></Card>;
  return (
    <Card title="What people did" info="From the audit log, newest first. Bans that rules set are not in it.">
      {q.data.length === 0 ? (
        <p className="text-body">No one has set, changed or lifted a ban on this address.</p>
      ) : (
        <ul className="flex flex-col gap-2 text-sm text-body">
          {q.data.map((e) => {
            const set = e.action === 'ban.lifted' ? undefined : (e.details?.after ?? e.details);
            return (
              <li key={e.seq} className="wrap-anywhere">
                {when(e.occurred_at)}: <span className="text-heading">{who(e.actor)}</span> {acts[e.action] ?? e.action}
                {set?.ends_at && `, until ${when(set.ends_at)}`}
                {set?.reason && `: ${set.reason}`}
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}
