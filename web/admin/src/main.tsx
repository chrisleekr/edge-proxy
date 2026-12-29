import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { Problem } from './api';
import { App } from './App';
import './index.css';

// Retries hide real errors from people fixing config; one is enough for
// a flaky network. A 4xx answer will not change on retry, so it shows at once.
const qc: QueryClient = new QueryClient({
  defaultOptions: { queries: { retry: (n, e) => n < 1 && !(e instanceof Problem && e.status >= 400 && e.status < 500), refetchOnWindowFocus: false } },
  queryCache: new QueryCache({
    // A 401 means the session ended: refetching 'me' shows the sign-in
    // form. 'me' itself is skipped, since App already handles its 401.
    onError: (e, q) => {
      if (e instanceof Problem && e.status === 401 && q.queryKey[0] !== 'me') void qc.invalidateQueries({ queryKey: ['me'] });
    },
  }),
  mutationCache: new MutationCache({
    // A wrong password is a 401 too: with nobody signed in, refetching 'me' would replace the sign-in form and lose its error.
    onError: (e) => {
      if (e instanceof Problem && e.status === 401 && qc.getQueryData(['me'])) void qc.invalidateQueries({ queryKey: ['me'] });
    },
  }),
});

async function boot() {
  // Vite replaces MODE at build time, so the normal build drops this branch and ships no demo code.
  if (import.meta.env.MODE === 'demo') await (await import('./demo/install')).install();
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <QueryClientProvider client={qc}>
        <App />
      </QueryClientProvider>
    </StrictMode>,
  );
}

void boot();
