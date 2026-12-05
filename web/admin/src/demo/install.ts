import { key, type Recording } from './key';

// The recording was made with admin's and the browser's clocks frozen, so Date stays at that moment. Relative times and time-based query strings then match what was recorded.
function freeze(at: number) {
  class Frozen extends Date {
    constructor(...args: unknown[]) {
      // @ts-expect-error Date's overloads take no spread; every call the UI makes is one Date accepts.
      super(...(args.length ? args : [at]));
    }
    static override now() {
      return at;
    }
  }
  globalThis.Date = Frozen as unknown as DateConstructor;
}

export async function install() {
  // api.json sits beside index.html: Vite copies it from demo-data, its publicDir in demo mode.
  const rec = (await (await fetch(`${import.meta.env.BASE_URL}api.json`)).json()) as Recording;
  freeze(Date.parse(rec.time));

  // Visitors must know the data is a recording before they try to save.
  const notice = document.createElement('p');
  notice.className = 'bg-soft px-4 py-1.5 text-center text-xs text-body';
  notice.textContent = 'The demo is read-only. It shows sample data recorded at one moment, and saves are not kept.';
  document.body.prepend(notice);

  // The route owns the hash, so an in-page anchor such as the skip link or an On this page link would replace the route. It scrolls and focuses its target instead.
  document.addEventListener('click', (e) => {
    const a = (e.target as Element).closest('a[href^="#"]:not([href^="#/"])');
    if (!a) return;
    e.preventDefault();
    const el = document.getElementById(a.getAttribute('href')!.slice(1));
    el?.scrollIntoView();
    el?.focus({ preventScroll: true });
  });

  const real = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    const req = new Request(input, init);
    const u = new URL(req.url);
    if (u.origin !== window.location.origin || !u.pathname.startsWith('/api/')) return real(input, init);
    const k = key(req.method, u.pathname + u.search, req.method === 'GET' ? null : await req.text());
    const hit = rec.responses[k];
    if (hit) return new Response(hit.status === 204 ? null : hit.body, { status: hit.status, headers: { 'Content-Type': hit.type } });
    // The replay check fails on this line, so a recorded page that asks for anything the recording lacks is caught before deploy.
    console.error(`demo: not recorded: ${k}`);
    // 403, never 401: the UI treats a 401 as an ended session and shows sign-in.
    const title = req.method === 'GET' ? 'Not part of the demo' : 'The demo is read-only';
    return Response.json({ title, status: 403 }, { status: 403, headers: { 'Content-Type': 'application/problem+json' } });
  };
}
