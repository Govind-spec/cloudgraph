import { describe, expect, it } from 'vitest';
import { analysisMarkdown, compare, comparisonMarkdown, ingest, inspect, larkspurPay, plan, planMarkdown, RULES, toSarif, type Bundle } from '../src/index.ts';
import { escapeMarkdown } from '../src/report/markdown.ts';
import { allow, doc, environment } from './helpers.ts';

const larkspur = inspect(ingest(larkspurPay()));
interface Sarif { version: string; runs: { tool: { driver: { rules: { id: string; name: string; properties: { 'security-severity': string } }[] } }; results: { ruleId: string; ruleIndex: number; level: string; message: { text: string }; partialFingerprints: { cloudgraphFinding: string; primaryLocationLineHash: string }; locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }[]; invocations: { toolExecutionNotifications: { message: { text: string } }[] }[] }[] }

/** Tries to break out of a table cell, start a link, mention somebody and add a heading. */
const HOSTILE = 'x|y`[click](javascript:alert(1))<img src=x>@octocat\n# injected';
const hostile = (): Bundle => {
  const bundle = JSON.parse(JSON.stringify(larkspurPay())) as Bundle;
  bundle.name = HOSTILE;
  for (const a of bundle.accounts) a.name = `${a.name} ${HOSTILE}`;
  return bundle;
};

describe('SARIF', () => {
  const sarif = toSarif(larkspur.analysis, 'larkspur.json') as Sarif;
  const [run] = sarif.runs;

  it('has one result per finding that is not covered by another one', () => {
    expect(sarif.version).toBe('2.1.0');
    expect(run?.results.map((r) => r.partialFingerprints.cloudgraphFinding)).toEqual(larkspur.analysis.findings.filter((f) => !f.coveredBy).map((f) => f.id));
  });

  it('refers to rules by the right index', () => {
    for (const r of run?.results ?? []) expect(run?.tool.driver.rules[r.ruleIndex]?.id).toBe(r.ruleId);
    for (const r of run?.tool.driver.rules ?? []) {
      expect(RULES).toHaveProperty(r.id);
      expect(r.name).toMatch(/^[A-Za-z]+$/);
    }
  });

  it('puts the score on the scale of code scanning', () => {
    for (const r of run?.results ?? []) expect(['error', 'warning', 'note']).toContain(r.level);
    for (const rule of run?.tool.driver.rules ?? []) {
      const scores = larkspur.analysis.findings.filter((f) => f.rule === rule.id && !f.coveredBy).map((f) => f.risk.score);
      expect(rule.properties['security-severity']).toBe((Math.max(...scores) / 10).toFixed(1));
    }
  });

  it('gives every result a fingerprint of its own', () => {
    const hashes = run?.results.map((r) => r.partialFingerprints.primaryLocationLineHash) ?? [];
    expect(new Set(hashes).size).toBe(hashes.length);
  });

  it('encodes the path of the snapshot', () => {
    const { runs: [other] } = toSarif(larkspur.analysis, 'my snap [1].json') as Sarif;
    expect(other?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('my%20snap%20%5B1%5D.json');
  });

  it('says what is missing in the snapshot', () => {
    const { analysis } = inspect(ingest({ ...larkspurPay(), warnings: ['Account 1: secrets could not be read (AccessDenied).'] }));
    const { runs: [other] } = toSarif(analysis, 'x.json') as Sarif;
    expect(other?.invocations[0]?.toolExecutionNotifications.map((n) => n.message.text)).toEqual(['Account 1: secrets could not be read (AccessDenied).']);
    expect(analysisMarkdown(analysis)).toContain('secrets could not be read');
  });
});

describe('Markdown', () => {
  it('reports every open finding and every refutation', () => {
    const text = analysisMarkdown(larkspur.analysis);
    for (const f of larkspur.analysis.findings.filter((x) => !x.coveredBy)) expect(text).toContain(`## ${escapeMarkdown(f.title)}`);
    for (const r of larkspur.analysis.refutations) expect(text).toContain(escapeMarkdown(r.claim));
  });

  it('keeps names from the snapshot from turning into markup', () => {
    const before = inspect(ingest(hostile()));
    const after = inspect(ingest({ ...hostile(), accounts: hostile().accounts.slice(0, 5) }));
    const texts = [analysisMarkdown(before.analysis), comparisonMarkdown(compare(before, after)), planMarkdown(plan(before))];
    expect(texts[0]).toContain('octocat');
    for (const text of texts) {
      const prose = text.replaceAll(/^(`{3,})[^\n]*\n[\s\S]*?\n\1$/gm, '').replaceAll(/`[^`\n]*`/g, '');
      expect(prose).not.toMatch(/^# injected/m);
      expect(prose).not.toContain('@octocat');
      expect(prose).not.toMatch(/(?<!\\)\[click/);
      expect(prose).not.toMatch(/(?<!\\)<img/);
    }
  });

  it('makes no links, and hides nothing with invisible characters', () => {
    const text = escapeMarkdown('see https://evil.example or www.evil.example ~~gone~~ &commat;octocat \u202Egnp.exe a\u200Bb \u001b[31m');
    expect(text).not.toMatch(/https?:\/\/|www\.evil|(?<!\\)~|(?<!\\)&commat|[\u202A-\u202E\u001b]/);
  });

  it('lists what a plan resolves and what it leaves open', () => {
    const result = plan(larkspur);
    const text = planMarkdown(result);
    result.fixes.forEach((f, i) => expect(text).toContain(`## ${i + 1}. ${escapeMarkdown(f.title)}`));
    for (const r of result.remaining) expect(text).toContain(escapeMarkdown(r.reason));
  });

  it('keeps a policy inside its code block, whatever it contains', () => {
    const env = environment({ users: { ana: { policy: doc(allow(['iam:PutUserPolicy', 's3:GetObject'], '*', { Sid: 'a```\n# injected' })) } } });
    const text = planMarkdown(plan(inspect(env)));
    const fences = [...text.matchAll(/^(`{3,})/gm)].map((m) => m[1]);
    expect(fences.length % 2).toBe(0);
    for (let i = 0; i < fences.length; i += 2) expect(fences[i]).toBe(fences[i + 1]);
    expect(text.replaceAll(/^(`{3,})[^\n]*\n[\s\S]*?\n\1$/gm, '')).not.toContain('# injected');
  });
});
