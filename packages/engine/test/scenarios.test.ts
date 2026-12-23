import { readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { analyze } from '../src/findings/analyze.ts';
import { displayName, shortName } from '../src/policy/arn.ts';
import type { Analysis, Finding } from '../src/findings/types.ts';
import { ingest } from '../src/model/ingest.ts';
import type { Bundle } from '../src/model/bundle.ts';
import { SCENARIOS, type Scenario } from '../src/simulate/scenarios.ts';

// The files are read from disk, so this also checks what a user would load.
const directory = new URL('../../../scenarios/', import.meta.url);
const files = readdirSync(directory).filter((f) => f.endsWith('.json')).sort();
const load = (file: string): Scenario => JSON.parse(readFileSync(new URL(file, directory), 'utf8')) as Scenario;
const run = (bundle: Bundle): Analysis => {
  const env = ingest(bundle);
  expect(env.warnings).toEqual([]);
  return analyze(env);
};
const matching = (a: Analysis, s: Scenario): Finding[] =>
  a.findings.filter((f) => f.rule === s.expect.rule && f.subjects.some((x) => displayName(shortName(x)) === s.expect.subject));

describe('scenario files', () => {
  it('are up to date with their source', () => {
    expect(files).toEqual(SCENARIOS.map((s) => `${s.id}.json`).sort());
    for (const s of SCENARIOS) expect(load(`${s.id}.json`)).toEqual(JSON.parse(JSON.stringify(s)));
  });
});

describe.each(files.map(load))('$id', (scenario) => {
  it('reports the vulnerable version', () => {
    const found = matching(run(scenario.vulnerable), scenario);
    expect(found).toHaveLength(1);
    if (scenario.expect.path) expect(found[0]?.steps.map((s) => s.technique)).toEqual(scenario.expect.path);
  });

  it('stays quiet about the safe version', () => {
    const analysis = run(scenario.safe);
    expect(matching(analysis, scenario).map((f) => f.title)).toEqual([]);
    if (scenario.refutedBy) expect(analysis.refutations.map((r) => r.layer)).toContain(scenario.refutedBy);
  });
});
