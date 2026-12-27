import { type AnchorHTMLAttributes, type MouseEvent, type ReactNode, useEffect, useSyncExternalStore } from 'react';

// A path router over the History API: the admin needs only exact paths and
// one numeric parameter, which a routing library would not simplify.

// GitHub Pages has no index.html fallback for deep links, and MkDocs owns the site's 404 page, so the docs demo keeps the app path in the hash.
const hashed = import.meta.env.MODE === 'demo';
export const loc = () => (hashed ? new URL(window.location.hash.slice(1) || '/', window.location.origin) : window.location);
export const toURL = (to: string) => (hashed ? `#${to}` : to);

const here = () => loc().pathname + loc().search;

// Screens holding edits that leaving would lose register a message here.
const guards = new Set<{ message: string }>();
// leaveOK asks every guard but own, the one of a form whose changes are kept.
export const leaveOK = (own?: string) => [...guards].every((g) => g.message === own || confirm(g.message));

// Back and forward have already moved the URL when popstate fires, so a
// refusal puts the screen's URL back. Registered at load, this runs before
// the store below reads the URL.
let shown = here();
window.addEventListener('popstate', () => {
  if (here() === shown) return;
  if (leaveOK()) shown = here();
  else window.history.pushState(null, '', toURL(shown));
});

const subscribe = (cb: () => void) => {
  window.addEventListener('popstate', cb);
  return () => window.removeEventListener('popstate', cb);
};

export function usePath() {
  return useSyncExternalStore(subscribe, () => loc().pathname);
}

// useSearch keeps a screen's choices, such as filters and the time range,
// in the address, so a view can be bookmarked and shared. set replaces the
// entry: changing a filter is not a step back should undo. An empty value
// removes its key.
export function useSearch() {
  const search = useSyncExternalStore(subscribe, () => loc().search);
  const set = (changes: Record<string, string>) => {
    const p = new URLSearchParams(loc().search);
    for (const [k, v] of Object.entries(changes)) {
      if (v) p.set(k, v);
      else p.delete(k);
    }
    window.history.replaceState(null, '', toURL(`${loc().pathname}${p.size ? `?${p}` : ''}`));
    shown = here();
    window.dispatchEvent(new PopStateEvent('popstate'));
  };
  return [new URLSearchParams(search), set] as const;
}

// keep carries the picked time range on to a target that sets none, so it
// holds from screen to screen.
export function keep(to: string) {
  // The demo holds one recorded range, so a picked range would turn every later screen into an error.
  if (hashed) return to;
  const range = new URLSearchParams(loc().search).get('range');
  if (!range || /[?&]range=/.test(to)) return to;
  const [target = '', ...hash] = to.split('#');
  return `${target}${target.includes('?') ? '&' : '?'}range=${encodeURIComponent(range)}${hash.length ? `#${hash.join('#')}` : ''}`;
}

// navigate asks every guard first unless force is set, which screens use
// when they have just saved their own edits.
export function navigate(to: string, { force = false } = {}) {
  if (!force && !leaveOK()) return;
  window.history.pushState(null, '', toURL(keep(to)));
  shown = here();
  window.dispatchEvent(new PopStateEvent('popstate'));
  // Reset first so the new screen does not inherit the old offset. A #id card
  // is scrolled to here if already shown, or by Card when it renders later.
  window.scrollTo(0, 0);
  const id = to.split('#')[1];
  if (id) requestAnimationFrame(() => document.getElementById(id)?.scrollIntoView());
}

// useLeaveGuard asks before leaving the screen, in the app or the browser,
// while message is set.
export function useLeaveGuard(message: string | undefined) {
  useEffect(() => {
    if (!message) return;
    const g = { message };
    guards.add(g);
    return () => void guards.delete(g);
  }, [message]);
  useBeforeUnload(!!message);
}

// useBeforeUnload asks the browser to confirm a reload or close.
export function useBeforeUnload(when: boolean) {
  useEffect(() => {
    if (!when) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', ask);
    return () => window.removeEventListener('beforeunload', ask);
  }, [when]);
}

// Link marks itself current on its own path; current overrides that for
// links that stand for a whole section, and current={false} turns the match
// off for a tab whose path is shared.
// Extra props, such as a title or aria-label, go to the <a>.
export function Link({ to, children, current, ...props }: Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'> & { to: string; children: ReactNode; current?: boolean }) {
  // Subscribed, so the href follows a range picked after render.
  useSyncExternalStore(subscribe, () => loc().search);
  const onClick = (e: MouseEvent) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
    e.preventDefault();
    navigate(to);
  };
  const exact = loc().pathname === to.split(/[?#]/)[0];
  return (
    <a {...props} href={toURL(keep(to))} onClick={onClick} aria-current={current === false ? undefined : exact ? 'page' : current ? 'true' : undefined}>
      {children}
    </a>
  );
}
