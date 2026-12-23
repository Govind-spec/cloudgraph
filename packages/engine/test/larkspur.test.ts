import { readFileSync } from 'node:fs';
import { beforeAll, describe, expect, it } from 'vitest';
import { inspect, type Inspection } from '../src/findings/analyze.ts';
import { compare } from '../src/diff/compare.ts';
import { parseEnvironment } from '../src/model/ingest.ts';
import { applyEdits } from '../src/remediation/edits.ts';
import { optionsFor, plan, type Plan } from '../src/remediation/plan.ts';
import { larkspurPay } from '../src/simulate/larkspur.ts';

/** The complete expected result for the simulated organization: rule, subject, and whether another finding covers it. */
const EXPECTED = [
  'ADM-01 dev-account-automation', 'ADM-01 payments-cfn-exec',
  'CMB-01 datacenter-migration (covered)', 'CMB-01 datacenter-migration (covered)', 'CMB-01 db-maintenance',
  'CMB-03 ben.ito +4 (covered)', 'CMB-03 datacenter-migration (covered)', 'CMB-03 db-maintenance', 'CMB-03 receipt-webhook',
  'ESC-01 airflow-worker', 'ESC-01 ben.ito +3', 'ESC-01 ben.ito +3', 'ESC-01 contractor.jules', 'ESC-01 datacenter-migration', 'ESC-01 payments-deploy', 'ESC-01 tess.vidal',
  'ESC-02 DataEngineer (SSO)', 'ESC-02 DataScientist (SSO)', 'ESC-02 SupportEngineer (SSO)',
  'EXC-01 ben.ito +4 (covered)', 'EXC-01 receipt-webhook', 'EXC-02 ben.ito +4 (covered)', 'EXC-02 datacenter-migration (covered)', 'EXC-04 platform-automation',
  'EXC-05 ben.ito +4 (covered)', 'EXC-05 datacenter-migration (covered)',
  'EXP-01 larkspur-support-uploads', 'EXP-02 datacenter-migration', 'EXP-02 vendor-monitoring', 'EXP-03 github-actions-deploy', 'EXP-04 settlement-events',
  'HYG-01 ben.ito', 'HYG-02 ben.ito', 'HYG-02 bi-dashboard', 'HYG-02 ci-legacy', 'HYG-02 siem-forwarder', 'HYG-03 datacenter-migration (covered)',
];

let start: Inspection;
let remediation: Plan;
beforeAll(() => {
  start = inspect(parseEnvironment(readFileSync(new URL('../../../datasets/larkspur-pay.json', import.meta.url), 'utf8')));
  remediation = plan(start);
});
const nameOf = (arn: string): string => start.analysis.principals.find((p) => p.arn === arn)?.name ?? start.analysis.resources.find((r) => r.arn === arn)?.name ?? arn;

describe('Larkspur Pay', () => {
  it('is generated from the source in this repository', () => {
    const file = JSON.parse(readFileSync(new URL('../../../datasets/larkspur-pay.json', import.meta.url), 'utf8')) as unknown;
    expect(file).toEqual(JSON.parse(JSON.stringify(larkspurPay())));
  });

  it('loads without warnings', () => expect(start.analysis.warnings).toEqual([]));

  it('has exactly the expected findings', () => {
    const actual = start.analysis.findings.map((f) => `${f.rule} ${nameOf(f.subjects[0] ?? '')}${f.subjects.length > 1 ? ` +${f.subjects.length - 1}` : ''}${f.coveredBy ? ' (covered)' : ''}`);
    expect(actual.sort()).toEqual(EXPECTED);
  });

  it('explains every look-alike that is contained', () => {
    const refuted = start.analysis.refutations.map((r) => `${nameOf(r.principal)}: ${r.layer}`);
    for (const expected of [
      'service-role-factory: Permissions boundary', 'intern.noor: Permissions boundary', 'platform-automation: Service control policy',
      'load-test: Resource policy', 'reconciliation-report: Resource policy', 'larkspur-partner-feeds: Resource policy', 'larkspur-research-exchange: Resource control policy',
    ]) expect(refuted).toContain(expected);
  });

  it('never both reports and refutes the same thing', () => {
    const { findings, refutations } = start.analysis;
    const escalators = new Set(findings.filter((f) => f.rule === 'ESC-01').flatMap((f) => f.subjects));
    expect(refutations.filter((r) => r.kind === 'escalation' && escalators.has(r.principal))).toEqual([]);
    const open = new Set(findings.filter((f) => f.rule === 'EXP-01').flatMap((f) => f.subjects));
    expect(refutations.filter((r) => r.kind === 'exposure' && open.has(r.principal))).toEqual([]);
  });

  it('gives a score that can be recomputed from its explanation', () => {
    for (const f of start.analysis.findings) {
      const [impact, ...rest] = f.risk.factors;
      const product = rest.reduce((n, x) => Math.min(100, n * x.value), impact?.value ?? 0);
      expect(Math.round(product)).toBe(f.risk.score);
      expect(Math.round(f.risk.factors.reduce((n, x) => n + x.points, 0))).toBe(f.risk.score);
    }
  });

  it('is deterministic', () => {
    const again = inspect(parseEnvironment(JSON.stringify(larkspurPay()))).analysis;
    const { stats: _, ...rest } = again;
    const { stats: __, ...first } = start.analysis;
    expect(rest).toEqual(first);
  });
});

describe('remediation plan', () => {
  /**
   * The deployment role has to update functions, and whoever may change the configuration of a function can make it run
   * other code. No edit of a policy resolves that without stopping deployments, so the plan has to leave it and say why.
   */
  const inherent = ['payments-cfn-exec can read larkspur-receipts', 'payments-deploy can read larkspur-receipts'];

  it('closes every path that can be closed without breaking recorded activity', () => {
    expect(remediation.after.counts).toMatchObject({ critical: 0, high: 0 });
    expect(remediation.after.exposed).toBe(3); // the two, and the pipeline that assumes the deployment role
    expect(remediation.fixes.flatMap((f) => f.breaks)).toEqual([]);
  });

  it('says why the rest stays open', () => {
    const left = remediation.remaining.filter((r) => inherent.includes(r.title));
    expect(left.map((r) => r.severity)).toEqual(['low', 'low']);
    expect(left[0]?.summary).toContain('receipt-webhook'); // the finding does not exist before the changes, so the plan has to explain it
    for (const { reason } of left) expect(reason).toMatch(/break something that is in use \(.*lambda:UpdateFunctionConfiguration.*needs a decision by the owner/);
  });

  it('holds when all edits are applied to the original in one go', () => {
    const end = inspect(applyEdits(start.env, remediation.fixes.flatMap((f) => f.edits)));
    expect(end.analysis.findings.filter((f) => f.goal).map((f) => f.title).sort()).toEqual(inherent);
    const c = compare(start, end);
    expect(c.broken.filter((b) => b.certain)).toEqual([]);
    expect(c.findings.introduced).toEqual([]);
    expect(c.reach.filter((r) => r.change === 'gained')).toEqual([]);
    expect(c.verdict).toBe('safer');
  });

  it('never increases risk along the way', () => {
    const totals = [remediation.before, ...remediation.fixes.map((f) => f.after)].map((l) => l.total);
    for (let i = 1; i < totals.length; i++) expect(totals[i]).toBeLessThanOrEqual(totals[i - 1] as number);
  });

  it('leaves the original environment untouched', () => {
    const fresh = inspect(parseEnvironment(JSON.stringify(larkspurPay())));
    expect(start.env.principals).toEqual(fresh.env.principals);
    expect(start.env.managedPolicies).toEqual(fresh.env.managedPolicies);
  });

  it('offers options for a single finding, and says which of them break something', () => {
    const finding = start.analysis.findings.find((f) => f.rule === 'ESC-01' && nameOf(f.subjects[0] ?? '') === 'payments-deploy');
    const options = optionsFor(start, finding!);
    expect(options.length).toBeGreaterThan(2);
    expect(options[0]).toMatchObject({ solves: true, breaks: [] });
    expect(options.some((o) => o.breaks.some((b) => b.action === 'iam:PassRole'))).toBe(true);
  });
});
