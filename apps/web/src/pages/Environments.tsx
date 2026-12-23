import { useState } from 'react';
import type { PageProps } from '../App.tsx';
import type { Source } from '../protocol.ts';
import { Commands, Problem, Working } from '../ui.tsx';

export function Environments({ data, go, open }: PageProps & { open(source: Source): Promise<void> }) {
  const [state, setState] = useState<{ busy: boolean; error: string | null }>({ busy: false, error: null });
  const [over, setOver] = useState(false);
  const load = async (source: Source | Promise<Source>): Promise<void> => {
    setState({ busy: true, error: null });
    try {
      await open(await source);
      go('overview');
    } catch (error) {
      setState({ busy: false, error: (error as Error).message });
    }
  };
  const read = (files: FileList | null): void => {
    const file = files?.[0];
    if (file) void load(file.text().then((text) => ({ type: 'text', text })));
  };
  return (
    <div className="environments">
      <h1>Environments</h1>
      <p className="muted intro">Now showing <b>{data.analysis.name}</b>.</p>
      {state.error && <Problem>{state.error}</Problem>}
      {state.busy && <Working label="Analyzing" />}
      <div className="columns">
        <section>
          <h2>Your own account</h2>
          <p>Only analyze accounts that you own or are authorized to assess.</p>
          <label className={`drop ${over ? 'is-over' : ''}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); read(e.dataTransfer.files); }}>
            <input type="file" accept="application/json,.json" onChange={(e) => { read(e.target.files); e.target.value = ''; }} />
            <b>Open a snapshot</b><span>or drop the file here</span>
          </label>
          <p className="note">The file stays on this computer. This page has no server, and its security policy forbids it to make network requests.</p>
          <h3>Take a snapshot</h3>
          <p>Uses the AWS CLI you already have, with read-only calls. Secret values are never read.</p>
          <Commands lines={['npm run cloudgraph -- collect --out local/account.snapshot.json --usage']} />
        </section>
        <section>
          <h2>Simulated organization</h2>
          <p>Larkspur Pay is a fictional payment company with six accounts, 69 identities, planted weaknesses, and look-alikes that are safe.</p>
          <button type="button" className="primary" onClick={() => void load({ type: 'demo' })}>Open Larkspur Pay</button>
        </section>
      </div>
      <section>
        <h2>Scenarios</h2>
        <p className="muted">Pairs of small environments that differ in one control. One of each pair is vulnerable and the other is not.</p>
        <ul className="scenarios">
          {data.scenarios.map((s) => (
            <li key={s.id}>
              <h3>{s.title}</h3>
              <p>{s.lesson}</p>
              <p className="muted">In the safe version: {s.difference[0]?.toLowerCase()}{s.difference.slice(1)}</p>
              <div className="buttons"><button type="button" onClick={() => void load({ type: 'scenario', id: s.id, version: 'vulnerable' })}>Open vulnerable<span className="sr-only"> version of {s.title}</span></button><button type="button" onClick={() => void load({ type: 'scenario', id: s.id, version: 'safe' })}>Open safe<span className="sr-only"> version of {s.title}</span></button></div>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
