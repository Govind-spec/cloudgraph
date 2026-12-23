import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { call } from './api.ts';
import type { Loaded, Source } from './protocol.ts';
import { Access } from './pages/Access.tsx';
import { Environments } from './pages/Environments.tsx';
import { Findings } from './pages/Findings.tsx';
import { GraphPage } from './pages/GraphPage.tsx';
import { Overview } from './pages/Overview.tsx';
import { PlanPage } from './pages/PlanPage.tsx';
import { WhatIf } from './pages/WhatIf.tsx';
import { Problem, Working } from './ui.tsx';

export interface PageProps { data: Loaded; route: string[]; go(path: string): void }

const PAGES: { id: string; label: string; page(props: PageProps & { open(source: Source): Promise<void> }): ReactNode }[] = [
  { id: 'overview', label: 'Overview', page: (p) => <Overview {...p} /> },
  { id: 'findings', label: 'Findings', page: (p) => <Findings {...p} /> },
  { id: 'graph', label: 'Graph', page: (p) => <GraphPage {...p} /> },
  { id: 'fix', label: 'Fix plan', page: (p) => <PlanPage {...p} /> },
  { id: 'what-if', label: 'What if', page: (p) => <WhatIf {...p} /> },
  { id: 'access', label: 'Ask', page: (p) => <Access {...p} /> },
  { id: 'environments', label: 'Environments', page: (p) => <Environments {...p} /> },
];

const parse = (): string[] => {
  const parts = window.location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  try {
    return parts.map(decodeURIComponent);
  } catch {
    return []; // a mangled link leads to the start page
  }
};

export function App() {
  const [data, setData] = useState<Loaded | null>(null);
  const [version, setVersion] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [route, setRoute] = useState(parse);

  useEffect(() => {
    const update = (): void => setRoute(parse());
    window.addEventListener('hashchange', update);
    return () => window.removeEventListener('hashchange', update);
  }, []);

  const [page, item] = [route[0], route.slice(1).join('/')];
  useEffect(() => { window.scrollTo({ top: 0 }); }, [page, item]);

  const go = useCallback((path: string) => { window.location.hash = `/${path}`; }, []);
  const open = useCallback(async (source: Source) => {
    const next = await call('load', [source]);
    setData(next);
    setVersion((v) => v + 1);
  }, []);
  useEffect(() => { open({ type: 'demo' }).catch((e: Error) => setError(e.message)); }, [open]);

  const current = PAGES.find((p) => p.id === route[0]) ?? PAGES[0]!;
  useEffect(() => { document.title = `${current.label} · CloudGraph`; }, [current]);
  const open_ = data?.analysis.findings.filter((f) => !f.coveredBy).length ?? 0;

  return (
    <div className="app">
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus(); }}>Skip to content</a>
      <header className="bar-top">
        <a className="brand" href="#/overview"><svg viewBox="0 0 32 32" width="24" height="24" aria-hidden="true"><path d="M8 23V13a4 4 0 0 1 4-4h8" /><circle className="from" cx="8" cy="23" r="3.6" /><circle className="to" cx="23" cy="9" r="4.4" /></svg>CloudGraph</a>
        <nav aria-label="Main">
          {PAGES.map((p) => <a key={p.id} href={`#/${p.id}`} aria-current={p === current ? 'page' : undefined}>{p.label}{p.id === 'findings' && data && <span className="count">{open_}</span>}</a>)}
        </nav>
        <ThemeSwitch />
      </header>
      <main id="main" tabIndex={-1} className={`page page-${current.id}`}>
        {error && <Problem>{error}</Problem>}
        {!data && !error && <Working label="Evaluating the simulated organization" />}
        {data && data.analysis.warnings.length > 0 && <details className="incomplete"><summary>This snapshot is incomplete, so the results may be too ({data.analysis.warnings.length})</summary><ul>{data.analysis.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul></details>}
        {data && <div className="page-body" key={version}>{current.page({ data, route: route.slice(1), go, open })}</div>}
      </main>
    </div>
  );
}

function ThemeSwitch() {
  const system = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  const [theme, setTheme] = useState(system);
  useEffect(() => { document.documentElement.dataset['theme'] = theme; }, [theme]);
  const other = theme === 'dark' ? 'light' : 'dark';
  return (
    <button type="button" className="quiet theme" onClick={() => setTheme(other)} aria-label={`Switch to ${other} mode`}>
      <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><circle cx="8" cy="8" r="6" /><path className="solid" d="M8 2a6 6 0 0 1 0 12z" /></svg>
    </button>
  );
}
