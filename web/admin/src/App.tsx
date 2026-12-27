import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { type FormEvent, Fragment, lazy, type ReactNode, Suspense, useEffect, useRef, useState } from 'react';
import { api, type Me, meQuery, Problem, providersQuery } from './api';
import { DraftProvider, useDraft, useOptionalDraft } from './draft';
import { hostsOf, phases, rulesOf } from './phases';
import { Audit } from './pages/Audit';
import { Autopilot, AutopilotCase } from './pages/Autopilot';
import { Dashboard } from './pages/Dashboard';
import { Fleet, Stats } from './pages/Fleet';
import { BannedIP, BannedIPs } from './pages/BannedIPs';
import { IPLists } from './pages/IPLists';
import { Memory, NoteDetail } from './pages/Memory';
import { Notifications } from './pages/Notifications';
import { RouteDetail, Routes } from './pages/Routes';
import { describe, isEmpty } from './pages/DiffView';
import { Publish, useDraftDiff, useVersions } from './pages/Publish';
import { Rules } from './pages/Rules';
import { Subject } from './pages/Subject';
import { Palette } from './Palette';
import { ValueListEditor } from './pages/ValueListEditor';
import { CORS, Issuers, Settings, type Template, Templates, ValueLists, contentLabel } from './pages/Sections';
import { TemplateEditor } from './pages/TemplateEditor';
import { Tests } from './pages/Tests';
import { Account, Users } from './pages/Users';
import { Compare, VersionDetail, Versions } from './pages/Versions';
import { allowed, nav } from './nav';
import { Link, navigate, usePath, useSearch } from './router';
import { ago, Button, CanWrite, Confirm, Crash, ErrorBox, Info, Input, Issues, Logo, Modal, NotFound, Notice, Pending, when, who, words } from './ui';

export function App() {
  const me = useQuery(meQuery);
  const expired = me.error instanceof Problem && me.error.status === 401;
  if (!me.data) {
    if (expired) return <Login />;
    // Only a network failure or a gateway status means admin did not answer;
    // any other Problem is an answer from admin and is shown as such.
    const silent = me.error && (!(me.error instanceof Problem) || [502, 503, 504].includes(me.error.status));
    if (silent) return <Unreachable />;
    return (
      <div className="p-6">
        <Pending error={me.error} />
      </div>
    );
  }
  // A session that ends mid-edit signs in over the screen, so the unsaved
  // draft and the screen's own edits survive.
  return (
    <>
      <Shell me={me.data} />
      {expired && (
        <Modal title="Session ended">
          <LoginForm username={me.data.username} />
        </Modal>
      )}
    </>
  );
}

// Unreachable replaces the app when admin does not answer at all, so the
// reader learns traffic is unaffected and is not left with a proxy's error.
function Unreachable() {
  return (
    <main className="grid min-h-screen place-items-center p-4">
      <div role="alert" className="flex w-full max-w-sm flex-col items-start gap-3 rounded-dialog bg-panel p-8 shadow-card">
        <h1>Admin is not answering</h1>
        <p className="text-body">Edges keep serving the version they already have, so traffic is not affected. Policy can't be viewed or changed until admin is back.</p>
        <Button onClick={() => window.location.reload()}>Try again</Button>
      </div>
    </main>
  );
}

function Login() {
  useEffect(() => {
    document.title = 'Sign in · Edge Proxy';
  }, []);
  return (
    <main className="grid min-h-screen place-items-center p-4">
      <div className="flex w-full max-w-sm flex-col gap-5 rounded-dialog bg-panel p-8 shadow-card">
        <div className="flex items-center gap-3">
          <Logo className="size-8 text-heading" />
          <h1>Edge Proxy</h1>
        </div>
        <LoginForm />
      </div>
    </main>
  );
}

const signinFailures: Record<string, string> = {
  expired: 'That sign-in took too long. Try again.',
  refused: 'The provider refused the sign-in.',
  busy: 'Too many sign-in attempts. Wait a moment and try again.',
  failed: 'The sign-in failed. Try again.',
  unavailable: 'The provider is not answering. Try again later.',
  not_linked: "That account isn't linked to an admin user. Sign in with your password, then link it on Account.",
};

function LoginForm({ username: known }: { username?: string }) {
  const qc = useQueryClient();
  const providersResult = useQuery(providersQuery);
  const providers = providersResult.data;
  const [search] = useSearch();
  const code = search.get('signin') ?? '';
  const failure =
    code === 'not_linked' && providers?.password === false
      ? "That account isn't linked to an admin user. Sign in with a linked provider, or ask an administrator."
      : signinFailures[code];
  const links = providers?.providers.map((p) => (
    <a
      key={p.id}
      href={`/api/auth/oidc/${encodeURIComponent(p.id)}/start`}
      className="rounded-control bg-panel px-3.5 py-1.5 text-center text-sm font-medium text-heading shadow-field hover:bg-soft"
    >
      Continue with {p.name}
    </a>
  ));
  const [username, setUsername] = useState(known ?? '');
  const [password, setPassword] = useState('');
  const login = useMutation({
    mutationFn: () => api('POST', '/api/auth/login', { username, password }),
    // Everything fetched while signed out failed, so refetch it all.
    onSuccess: () => qc.invalidateQueries(),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    login.mutate();
  };
  // The form waits for providers so a provider-only setup never shows a
  // password form that then disappears. If providers fail to load or take
  // too long, the password form still shows as the way in.
  const passwordForm = providers ? providers.password : providersResult.isError;
  return (
    <div className="flex flex-col gap-4">
      {providersResult.isPending && <Pending error={null} />}
      <ErrorBox error={providersResult.error} />
      {providersResult.error && (
        <Button type="button" className="self-start" disabled={providersResult.isFetching} onClick={() => void providersResult.refetch()}>
          Try again
        </Button>
      )}
      {failure && <Notice tone="red">{failure}</Notice>}
      {passwordForm && (
        <form onSubmit={submit} className="flex flex-col gap-4">
          {known && <p className="text-body">Sign in again to keep working. Unsaved changes are kept.</p>}
          <Input label="Username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus={!known} />
          <Input
            label="Password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            data-autofocus={known ? true : undefined}
            // The dialog looks for data-autofocus once, as it opens, which can be before providers load.
            autoFocus={!!known}
          />
          <ErrorBox error={login.error} />
          <Button type="submit" variant="primary" disabled={login.isPending}>
            {login.isPending ? 'Signing in…' : 'Sign in'}
          </Button>
        </form>
      )}
      {known && links?.length ? <p className="text-body">Continuing with a provider reloads the page, so unsaved changes are lost.</p> : null}
      {links}
    </div>
  );
}

// The rule editor brings the rule builder and its drag and drop, which only
// it uses, so they load when a rule is first opened.
const RuleEditor = lazy(() => import('./pages/RuleEditor').then((m) => ({ default: m.RuleEditor })));

// The war room brings the map and its outlines, which only it uses.
const WarRoom = lazy(() => import('./pages/WarRoom').then((m) => ({ default: m.WarRoom })));

// The section a path belongs to, so nested screens keep their nav link
// marked: a rule editor is under Rules, a version under Versions.
const sectionOf = (path: string) => `/${path.split('/')[1] ?? ''}`;

// Cmd on a Mac, Ctrl elsewhere.
const mac = /Mac|iP(hone|ad)/.test(navigator.platform);

function Shell({ me }: { me: Me }) {
  const path = usePath();
  const can = (p: string) => me.permissions.includes(p);
  // Below lg the nav is a drawer. It remembers the address it opened on, so
  // following a link closes it, including a host link that changes only the query.
  const at = path + useSearch()[0].toString();
  const [openOn, setOpenOn] = useState<string | null>(null);
  // Forget it once the address changes, or coming back to it reopens the drawer.
  if (openOn !== null && openOn !== at) setOpenOn(null);
  const open = openOn === at;
  const drawer = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    // Null while a lazy screen suspends the first render.
    const d = drawer.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  // Cmd+K on a Mac, Ctrl+K elsewhere, opens Find from any screen. Ctrl+K
  // on a Mac stays the text fields' delete to end of line.
  const [finding, setFinding] = useState(false);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'k' || !(mac ? e.metaKey : e.ctrlKey)) return;
      e.preventDefault();
      setFinding(true);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  // The draft needs config.read; without it the app still serves the
  // screens the role can read, such as the dashboard and stats.
  const Draft = can('config.read') ? DraftProvider : Fragment;
  // The war room fills the screen, so it has no sidebar or top bar.
  if (sectionOf(path) === '/traffic' && can('stats.read'))
    return (
      <Draft>
        <a href="#main" className="sr-only rounded-control bg-brand px-3 py-2 text-on-brand focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50">
          Skip to content
        </a>
        <Crash key={path}>
          <Suspense fallback={<Pending error={null} />}>
            <WarRoom />
          </Suspense>
        </Crash>
        {finding && <Palette onClose={() => setFinding(false)} />}
      </Draft>
    );
  return (
    <Draft>
      <a href="#main" className="sr-only rounded-control bg-brand px-3 py-2 text-on-brand focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50">
        Skip to content
      </a>
      <div className="flex min-h-screen flex-col lg:flex-row">
        {/* From lg up the sidebar stays in view while long screens scroll.
            Below lg it would leave tables too little width, so a bar stays
            at the top and the nav opens as a drawer. */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-line bg-panel/95 px-3 py-2.5 backdrop-blur lg:hidden">
          <Brand />
          <div className="flex gap-2">
            <Button onClick={() => setFinding(true)}>Find</Button>
            <Button className="inline-flex items-center gap-2" aria-haspopup="dialog" aria-expanded={open} onClick={() => setOpenOn(at)}>
              <span aria-hidden className="flex w-3.5 flex-col gap-[3px]">
                <span className="h-px bg-current" />
                <span className="h-px bg-current" />
                <span className="h-px bg-current" />
              </span>
              Menu
            </Button>
          </div>
        </header>
        <dialog
          ref={drawer}
          aria-label="Menu"
          className="drawer m-0 h-dvh max-h-none w-72 max-w-[85vw] bg-panel p-0 text-body shadow-float backdrop:bg-black/50 lg:hidden"
          onCancel={(e) => (e.preventDefault(), setOpenOn(null))}
          // A click on the backdrop lands on the dialog itself.
          onClick={(e) => e.target === e.currentTarget && setOpenOn(null)}
        >
          <div className="flex h-full flex-col gap-6 overflow-y-auto p-4">
            <div className="flex items-center justify-between gap-3">
              <Brand />
              <Button onClick={() => setOpenOn(null)}>Close</Button>
            </div>
            <NavLinks path={path} can={can} />
            <UserBar me={me} path={path} />
          </div>
        </dialog>
        <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col gap-6 overflow-y-auto border-r border-line bg-panel p-4 lg:flex">
          <Brand />
          <Button className="flex w-full items-center justify-between text-left" onClick={() => setFinding(true)}>
            Find
            <kbd className="text-xs font-normal text-muted">{mac ? '⌘K' : 'Ctrl K'}</kbd>
          </Button>
          <NavLinks path={path} can={can} />
          <UserBar me={me} path={path} />
        </aside>
        <main id="main" tabIndex={-1} className="flex min-w-0 flex-1 flex-col gap-5 p-4 focus:outline-none lg:p-8">
          {can('config.read') && <Track />}
          {/* Keyed by path so a save notice clears on the next screen. A running save goes on. */}
          {can('config.read') && <SaveBar key={`save ${path}`} path={path} canWrite={can('config.write')} />}
          <Crash key={path}>
            <Suspense fallback={<Pending error={null} />}>
              <CanWrite.Provider value={can('config.write')}>
                <Route path={path} can={can} />
              </CanWrite.Provider>
            </Suspense>
          </Crash>
        </main>
      </div>
      {finding && <Palette onClose={() => setFinding(false)} />}
    </Draft>
  );
}

function Brand() {
  return (
    <Link to="/" className="flex items-center gap-2 px-2">
      <Logo className="size-6 text-heading" />
      <span className="text-base font-semibold tracking-tight whitespace-nowrap text-heading">Edge Proxy</span>
    </Link>
  );
}

// NavLinks is the grouped nav, shared by the sidebar and the drawer.
function NavLinks({ path, can }: { path: string; can: (p: string) => boolean }) {
  const ruleHosts = useRuleHosts(path, can);
  return (
    <nav aria-label="Main" className="flex flex-col gap-5">
      {nav.map(({ group, links }) => {
        const shown = links.filter((n) => allowed(n, can));
        if (shown.length === 0) return null;
        return (
          <div key={group} className="flex flex-col gap-0.5">
            <p className="eyebrow mb-1 px-2 text-muted">{group}</p>
            {shown.map((n) => {
              const hosts = n.to === '/rules' ? ruleHosts : undefined;
              return (
                <Fragment key={n.to}>
                  <Link
                    to={n.to}
                    // With hosts listed, the host entry is the one marked, so one link is current.
                    current={sectionOf(path) === n.to && !(hosts?.ruled.length || hosts?.seen.length)}
                    className="rounded-control px-2 py-2 text-sm font-medium text-body hover:bg-soft hover:text-heading aria-[current]:bg-soft aria-[current]:text-heading lg:py-1.5"
                  >
                    {n.label}
                  </Link>
                  {hosts && (hosts.ruled.length > 0 || hosts.seen.length > 0) && <RuleHosts {...hosts} />}
                </Fragment>
              );
            })}
          </div>
        );
      })}
    </nav>
  );
}

// The stored route list can hold thousands of client-sent hosts, so the menu
// shows the busiest few; Find lists the rest.
const maxSeenHosts = 20;

// useRuleHosts is the hosts under Rules. ruled is every host some rule names,
// from the draft so unsaved edits show, plus the host open now, which shows
// before its first rule is saved. seen is the busiest hosts in traffic that
// no rule names. here is "" for All hosts and undefined outside Rules.
function useRuleHosts(path: string, can: (p: string) => boolean) {
  const d = useOptionalDraft();
  const [search] = useSearch();
  // The Palette's query, so the cache is shared.
  const routes = useQuery({
    queryKey: ['routes', 25],
    queryFn: () => api<{ routes: { host: string; rule_host: boolean; requests: number }[] }>('GET', '/api/observed-routes?hours=25'),
    enabled: can('stats.read'),
  });
  const here = sectionOf(path) === '/rules' ? (search.get('host') ?? '') : undefined;
  const named = d ? hostsOf(d.config) : [];
  const totals = new Map<string, number>();
  for (const r of routes.data?.routes ?? []) if (r.rule_host) totals.set(r.host, (totals.get(r.host) ?? 0) + r.requests);
  const seen = [...totals]
    .sort((a, b) => b[1] - a[1])
    .map(([h]) => h)
    .filter((h) => !named.includes(h))
    .slice(0, maxSeenHosts);
  const ruled = [...new Set([...named, ...(here && !seen.includes(here) ? [here] : [])])].sort();
  return { here, ruled, seen };
}

// RuleHosts lists the hosts under Rules, so one host's rules open from the sidebar.
function RuleHosts({ here, ruled, seen }: { here: string | undefined; ruled: string[]; seen: string[] }) {
  const item = 'block truncate rounded-control px-2 py-1 text-sm text-body hover:bg-soft hover:text-heading aria-[current]:bg-soft aria-[current]:text-heading';
  const host = (h: string) => (
    <li key={h}>
      <Link to={`/rules?host=${encodeURIComponent(h)}`} current={here === h} title={h} className={`${item} font-mono`}>
        {h}
      </Link>
    </li>
  );
  return (
    <ul aria-label="Rules by host" className="mb-1 ml-3 flex flex-col gap-0.5 border-l border-line pl-2">
      <li>
        <Link to="/rules" current={here === ''} className={item}>
          All hosts
        </Link>
      </li>
      {ruled.map(host)}
      {seen.length > 0 && <li className="px-2 pt-1 text-xs text-muted">Seen in traffic</li>}
      {seen.map(host)}
    </ul>
  );
}

function UserBar({ me, path }: { me: Me; path: string }) {
  return (
    <div className="mt-auto flex items-center justify-between gap-2 border-t border-line pt-4 text-sm">
      <Link to="/account" current={path === '/account'} className="rounded-control px-2 py-1 font-medium text-body hover:bg-soft hover:text-heading aria-[current]:bg-soft aria-[current]:text-heading">
        {me.username}
      </Link>
      <SignOut />
    </div>
  );
}

// A hand-typed address like /subjects/% is not valid percent-encoding, and
// decodeURIComponent would throw; the raw segment then finds nothing.
function decodePart(part = '') {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

function Route({ path, can }: { path: string; can: (p: string) => boolean }) {
  const parts = path.split('/').filter(Boolean);
  const routes: Record<string, () => ReactNode> = {
    '': () => <Dashboard can={can} />,
    // Keyed by path so moving between rules (back, forward) resets the form.
    rules: () => (parts[1] ? <RuleEditor key={path} phase={parts[1]} id={decodePart(parts[2])} /> : <Rules />),
    templates: () => (parts[1] ? <TemplateEditor key={path} name={decodePart(parts[1])} /> : <Templates />),
    'value-lists': () => (parts[1] ? <ValueListEditor key={path} list={parts[1] === '_new' ? '' : decodePart(parts[1])} /> : <ValueLists />),
    cors: () => <CORS />,
    issuers: () => <Issuers />,
    settings: () => <Settings canManage={can('settings.manage')} />,
    tests: () => <Tests canTest={can('config.test')} canWrite={can('config.write')} />,
    publish: () => <Publish can={can} />,
    versions: () => (parts[1] === 'compare' ? <Compare /> : parts[1] ? <VersionDetail version={Number(parts[1])} can={can} /> : <Versions can={can} />),
    routes: () => (parts[1] ? <RouteDetail key={path} id={Number(parts[1])} can={can} /> : <Routes can={can} />),
    fleet: () => <Fleet />,
    'ip-lists': () => <IPLists canManage={can('ip_lists.manage')} />,
    'banned-ips': () => (parts[1] ? <BannedIP key={path} ip={decodePart(parts[1])} /> : <BannedIPs />),
    stats: () => <Stats />,
    traffic: () => <WarRoom />,
    notifications: () => <Notifications canRead={can('config.read')} canManage={can('settings.manage')} />,
    autopilot: () =>
      parts[1] === 'cases' && parts[2] ? (
        <AutopilotCase key={path} id={Number(parts[2])} />
      ) : parts[1] === 'notes' ? (
        parts[2] ? (
          <NoteDetail key={path} id={Number(parts[2])} />
        ) : (
          <Memory />
        )
      ) : parts[1] ? (
        <NotFound />
      ) : (
        <Autopilot />
      ),
    audit: () => <Audit />,
    users: () => <Users can={can} />,
    account: () => <Account />,
    subjects: () => <Subject key={path} display={decodePart(parts[1])} />,
  };
  const r = routes[parts[0] ?? ''];
  // A typed or bookmarked address can reach a section the nav hides. A
  // client's page is reached from Stats, so it needs what Stats needs.
  const section = parts[0] === 'subjects' ? { to: '/subjects', perm: 'stats.read' } : nav.flatMap((g) => g.links).find((n) => n.to === sectionOf(path));
  if (r && section && !allowed(section, can)) return <NotFound title="No access">Your role cannot open this page.</NotFound>;
  return r ? r() : <NotFound />;
}

function SignOut() {
  const qc = useQueryClient();
  // Null for a role without config.read, which has no draft.
  const d = useOptionalDraft();
  const [error, setError] = useState<unknown>();
  const logout = async () => {
    if (d?.dirty && !confirm('Sign out and lose your unsaved changes to the draft?')) return;
    // A failed sign out leaves the session open, so the user must see it.
    try {
      await api('POST', '/api/auth/logout');
    } catch (e) {
      return setError(e);
    }
    navigate('/', { force: true });
    // Reset, not clear: App watches the me query, and a reset query loses
    // its data and refetches, so App sees the 401 and shows sign in.
    qc.removeQueries({ predicate: (q) => q.queryKey[0] !== 'me' });
    await qc.resetQueries({ queryKey: ['me'] });
  };
  return (
    <>
      <ErrorBox error={error} />
      <button type="button" className="rounded-control px-3 py-1 font-medium whitespace-nowrap text-heading shadow-field hover:bg-soft" onClick={() => void logout()}>
        Sign out
      </button>
    </>
  );
}

// Track shows where policy stands on every screen: the shared draft, a
// canary if one runs, and the live version, in the order a change travels.
function Track() {
  const d = useDraft();
  const versions = useVersions();
  const live = versions.data?.find((v) => v.status === 'active');
  const canary = versions.data?.find((v) => v.status === 'canary');
  const pct = useQuery({
    queryKey: ['canary'],
    queryFn: () => api<{ canary: { percent: number } | null }>('GET', '/api/canary'),
    enabled: !!canary,
    refetchInterval: 30_000,
  });
  const { against, diff } = useDraftDiff();
  const behind = !!live && d.draft.base_version !== live.version && d.draft.base_version !== canary?.version;
  const [draft, tone] = d.dirty
    ? ['Unsaved edits', 'text-warning']
    : d.draft.revision === 0
      ? ['Nothing saved yet', 'text-body']
      : behind
        ? [`${d.draft.base_version === null ? 'Not based' : `Based on v${d.draft.base_version}, not`} on live v${live.version}: rebase on Publish`, 'text-warning']
        : !diff.data || !against
          ? // Until the comparison loads, so the label does not flip.
            versions.isLoading || diff.isLoading
            ? ['…', 'text-body']
            : [`Saved, revision ${d.draft.revision}`, 'text-heading']
          : isEmpty(diff.data.diff)
            ? [`Same as ${against.status === 'canary' ? 'canary' : 'live'}`, 'text-body']
            : [`Not published: ${describe(diff.data.diff).toLowerCase()}`, 'text-warning'];
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-card bg-panel px-4 py-2.5 text-sm shadow-card">
      <Station to="/publish" name="Draft" title={d.draft.revision ? `Saved by ${who(d.draft.updated_by)} at ${when(d.draft.updated_at)}` : undefined}>
        <span className={tone}>{draft}</span>
      </Station>
      {canary && (
        <>
          <Arrow />
          <Station to="/publish" name="Canary">
            <span className="text-heading">
              v{canary.version}
              {pct.data?.canary && ` on ${pct.data.canary.percent}%`}
            </span>
          </Station>
        </>
      )}
      <Arrow />
      <Station to={live ? `/versions/${live.version}` : '/versions'} name="Live" title={live ? `Published ${when(live.published_at)}` : undefined}>
        {live ? (
          <span className="flex items-center gap-1.5 text-heading">
            <span aria-hidden className="size-2 rounded-full bg-success" />v{live.version}
            <span className="text-body">
              by {who(live.author)}, {ago(live.published_at)}
            </span>
          </span>
        ) : (
          <span className="text-body">{versions.data ? 'Nothing published yet' : '…'}</span>
        )}
      </Station>
      <span className="ml-auto">
        <Info label="draft, canary and live">
          Everyone edits one shared draft. Saving checks it with the same validator the edges run, so nothing invalid is saved. Publish makes the saved draft a new
          numbered version, on all traffic or first as a canary on part of it. Edges pick up a new version within about 5 seconds.
        </Info>
      </span>
    </div>
  );
}

function Station({ to, name, title, children }: { to: string; name: string; title?: string | undefined; children: ReactNode }) {
  return (
    <span title={title}>
      <Link to={to} className="-mx-1.5 flex items-baseline gap-2 rounded-control px-1.5 py-0.5 hover:bg-soft">
        <span className="eyebrow text-muted">{name}</span>
        {children}
      </Link>
    </span>
  );
}

// Hidden on phones, where the stations wrap onto their own lines.
const Arrow = () => (
  <span aria-hidden className="text-muted max-sm:hidden">
    →
  </span>
);

// SaveBar saves or discards the draft edits made on any screen.
const checking = 'Checking your changes…';
function SaveBar({ path, canWrite }: { path: string; canWrite: boolean }) {
  const d = useDraft();
  const { save } = d;
  // What an earlier screen already showed.
  const [shown] = useState({ data: save.data, error: save.error });
  const [discarding, setDiscarding] = useState(false);
  const blocked = !canWrite
    ? 'Your role cannot save the draft.'
    : d.stale
      ? 'Discard, then redo your changes on their version.'
      : d.invalid.length > 0
        ? `Fix the JSON in ${d.invalid.join(', ')} to save.`
        : !d.check
          ? checking
          : d.check.failed
            ? `Could not check your changes: ${d.check.failed}. Save is off until they can be checked.`
            : d.check.checked?.errors.length
              ? `Fix ${d.check.checked.errors.length === 1 ? 'the problem' : `the ${d.check.checked.errors.length} problems`} to save.`
              : undefined;
  // A fresh install's starter draft is valid but has never been saved, and
  // publish needs a saved draft, so the bar offers to save it unchanged.
  const unsaved = !d.dirty && d.draft.revision === 0 && canWrite;
  const ready = (d.dirty || unsaved) && !blocked && !d.saving && !discarding;
  const { mutate } = save;
  // Cmd or Ctrl+S saves the draft from any screen, as in an editor.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 's' || !(e.metaKey || e.ctrlKey)) return;
      e.preventDefault();
      if (ready) mutate();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [ready, mutate]);
  // An issue in a rule names it by position, such as
  // config.rate_limit_rules[3].id; this finds that rule's editor. Other
  // issues go to the page that edits their section.
  const ruleLink = (path: string) => {
    const m = /^config\.(\w+_rules)\[(\d+)\]/.exec(path);
    const p = m && phases.find((x) => x.key === m[1]);
    const r = p && rulesOf(d.config, p.key)[Number(m[2])];
    if (r) return `/rules/${p.phase}/${encodeURIComponent(r.id)}`;
    const tp = /^config\.global\.responses\["([^"]+)"\]/.exec(path);
    if (tp) return `/templates/${encodeURIComponent(tp[1]!)}`;
    if (/^config\.global\.(responses|defaults\.responses)\b/.test(path)) return '/templates';
    if (path.startsWith('config.global.cors_policies')) return '/cors';
    const g = /^config\.global\.lists\["([^"]+)"\]/.exec(path);
    if (g) return `/value-lists/${encodeURIComponent(g[1]!)}`;
    if (path.startsWith('config.global.lists')) return '/value-lists';
    if (path.startsWith('config.auth')) return '/issuers';
    if (/^config\.(global|kill_switch)\b/.test(path)) return '/settings';
    return undefined;
  };
  // No link to the page already open.
  const link = (p: string) => (ruleLink(p) === path ? undefined : ruleLink(p));
  // where names an issue's place for people: "rule login-per-ip, limit"
  // rather than config.rate_limit_rules[0].limit.
  const where = (p: string) => {
    // Fields named on screen differently from their config key.
    const label: Record<string, string> = { jwks_url: 'keys URL', algorithm: 'signing algorithm' };
    const rest = (r: string) => (r ? `, ${words(r.replace(/^\./, '').replace(/^\w+$/, (k) => label[k] ?? k)).replaceAll(' › ', ' ')}` : '');
    p = p.replace(/^(?!config\.)/, 'config.');
    const m = /^config\.(\w+_rules)\[(\d+)\](.*)$/.exec(p);
    const rule = m && rulesOf(d.config, phases.find((x) => x.key === m[1])?.key ?? 'config_rules')[Number(m[2])];
    if (m && rule) return `rule ${rule.id}${rest(m[3]!)}`;
    const i = /^config\.auth\.issuers\[(\d+)\](.*)$/.exec(p);
    if (i) {
      // Named by ID as on the Issuers page, by position until it has one.
      const is = d.config.auth.issuers?.[Number(i[1])] as { id?: unknown } | undefined;
      return `issuer ${typeof is?.id === 'string' && is.id ? is.id : Number(i[1]) + 1}${rest(i[2]!)}`;
    }
    const tc = /^config\.global\.client_allowlist(?:\[(\d+)\])?$/.exec(p);
    if (tc) return tc[1] ? `trusted client ${Number(tc[1]) + 1}` : 'trusted client allowlist';
    const t = /^config\.global\.(responses|cors_policies)\["([^"]+)"\](.*)$/.exec(p);
    const tv = t && t[1] === 'responses' ? /^\.variants\[(\d+)\](.*)$/.exec(t[3]!) : null;
    if (t && tv) {
      const ct = (d.config.global.responses as Record<string, Template> | undefined)?.[t[2]!]?.variants?.[Number(tv[1])]?.content_type;
      return `template ${t[2]}, ${contentLabel(ct) ?? `body ${Number(tv[1]) + 2}`}${rest(tv[2]!)}`;
    }
    if (t) return `${t[1] === 'responses' ? 'template' : 'CORS policy'} ${t[2]}${rest(t[3]!)}`;
    const g = /^config\.global\.lists\["([^"]+)"\](.*)$/.exec(p);
    // Values are edited one per line, so a value is named by its line.
    const gv = g && /^\.values\[(\d+)\]$/.exec(g[2]!);
    if (gv) return `value list ${g[1]}, line ${Number(gv[1]) + 1}`;
    if (g) return `value list ${g[1]}${rest(g[2]!)}`;
    return words(p);
  };
  const done = !d.dirty && save.data !== shown.data ? save.data : undefined;
  // With nothing left to save, only the screen it failed on shows the error.
  const failed = d.dirty || unsaved || save.error !== shown.error ? save.error : null;
  if (!d.dirty && !unsaved && !done && !failed) return null;
  // Below lg the top bar (about 61px) is sticky too and sits above this one,
  // so the bar sticks under it or the top bar would cover Save draft.
  return (
    <div className="sticky top-18 z-10 flex flex-col gap-2 rounded-card bg-panel p-3 shadow-float lg:top-2">
      {(d.dirty || unsaved) && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-full bg-brand px-2.5 py-0.5 text-xs font-medium text-on-brand">Draft</span>
          <div className="mr-auto flex flex-col">
            <span className="text-sm text-heading">
              {d.stale
                ? `${who(d.draft.updated_by)} saved the draft at ${when(d.draft.updated_at)}, after you started editing.`
                : unsaved
                  ? 'The starter draft is not saved yet. Save it to publish it.'
                  : 'Unsaved changes to the draft.'}
            </span>
            {blocked && <span className={`text-sm ${blocked === checking ? 'text-body' : 'text-danger'}`}>{blocked}</span>}
          </div>
          <Button variant="primary" disabled={!ready} onClick={() => save.mutate()} title="Cmd or Ctrl+S">
            {d.saving ? 'Saving…' : 'Save draft'}
          </Button>
          {d.dirty && <Button disabled={d.saving} onClick={() => setDiscarding(true)}>Discard</Button>}
          {discarding && (
            <Confirm title="Discard changes?" action="Discard changes" variant="danger" onConfirm={() => (d.discard(), save.reset())} onClose={() => setDiscarding(false)}>
              Every unsaved change on every screen goes back to the saved draft.
            </Confirm>
          )}
        </div>
      )}
      {/* The rule editor lists its own rule's problems, so the bar leaves those
          out there. Other screens may not show every problem (JSON mode, a whole
          list), so the bar lists them all. */}
      {d.dirty && <Issues issues={d.check?.checked?.errors.filter((i) => !(path.startsWith('/rules/') && ruleLink(i.path) === path))} link={link} where={where} />}
      {/* The stale line above already explains a save someone else beat. */}
      {!d.stale && <ErrorBox error={failed} link={link} />}
      {done && (
        <div className="flex flex-col gap-2 text-sm">
          <p role="status">
            Saved revision {done.revision}.{' '}
            {!!done.test_results?.length && `${done.test_results.filter((t) => t.pass).length} of ${done.test_results.length} tests pass. `}
            Edges still serve the live version until you{' '}
            <Link to="/publish" className="underline">
              publish
            </Link>
            .
          </p>
          <Issues issues={done.warnings} tone="amber" link={link} where={where} />
        </div>
      )}
    </div>
  );
}
