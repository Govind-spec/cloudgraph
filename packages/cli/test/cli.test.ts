import { execFile, spawn } from 'node:child_process';
import { chmodSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('../../..', import.meta.url));
const main = join(root, 'packages/cli/src/main.ts');
const larkspur = join(root, 'datasets/larkspur-pay.json');
const temp = mkdtempSync(join(tmpdir(), 'cloudgraph-'));

const cli = (args: string[], options: { env?: NodeJS.ProcessEnv; input?: string } = {}): Promise<{ code: number; out: string; err: string }> =>
  new Promise((resolve) => {
    const child = execFile(process.execPath, [main, ...args], { env: { ...process.env, NO_COLOR: '1', ...options.env }, maxBuffer: 1e8 }, (error, out, err) => resolve({ code: error ? Number(error.code) : 0, out, err }));
    child.stdin?.end(options.input ?? '');
  });

/** The two versions of a scenario, as files. */
const scenario = (id: string): { vulnerable: string; safe: string } => {
  const s = JSON.parse(readFileSync(join(root, `scenarios/${id}.json`), 'utf8')) as Record<string, unknown>;
  const write = (key: string): string => {
    const path = join(temp, `${id}-${key}.json`);
    writeFileSync(path, JSON.stringify(s[key]));
    return path;
  };
  return { vulnerable: write('vulnerable'), safe: write('safe') };
};

const A = '123456789012';
const arn = (rest: string): string => `arn:aws:iam::${A}:${rest}`;
const doc = (...Statement: object[]): object => ({ Version: '2012-10-17', Statement });
const allow = (Action: string | string[], Resource: string | string[] = '*'): object => ({ Effect: 'Allow', Action, Resource });
/** A small snapshot as a file. */
const snapshot = (name: string, account: object, rest: object = {}): string => {
  const path = join(temp, `${name}.json`);
  writeFileSync(path, JSON.stringify({ format: 'cloudgraph/v1', name: 'test', asOf: '2026-06-01T00:00:00Z', accounts: [{ id: A, name: 'prod', ...account }], ...rest }));
  return path;
};
const eve = (...statements: object[]): object => ({ UserDetailList: [{ UserName: 'eve', Arn: arn('user/eve'), UserPolicyList: [{ PolicyName: 'own', PolicyDocument: doc(...statements) }] }], RoleDetailList: [] });

describe.concurrent('cloudgraph', { timeout: 180_000 }, () => {
  it('reports findings, and what is contained', async () => {
    const { code, out } = await cli(['analyze', larkspur]);
    expect(code).toBe(0);
    expect(out).toMatch(/CRITICAL +\d+ +ESC-01 +payments-deploy can become administrator of payments-prod/);
    expect(out).toMatch(/CONTAINED +The identity policy of platform-automation/);
  });

  it('fails the build only when a finding is severe enough', async () => {
    const { vulnerable, safe } = scenario('passrole-lambda');
    expect((await cli(['analyze', vulnerable, '--fail-on', 'low'])).code).toBe(1);
    expect((await cli(['analyze', vulnerable, '--fail-on', 'critical'])).code).toBe(0);
    expect((await cli(['analyze', safe, '--fail-on', 'high'])).code).toBe(0);
  });

  it('writes SARIF that code scanning can read', async () => {
    const { out } = await cli(['analyze', larkspur, '--format', 'sarif']);
    const { version, runs: [run] } = JSON.parse(out);
    expect(version).toBe('2.1.0');
    expect(run.results.length).toBeGreaterThan(20);
    for (const r of run.results) {
      expect(run.tool.driver.rules[r.ruleIndex].id).toBe(r.ruleId);
      expect(r.locations[0].physicalLocation.region.startLine).toBe(1);
      expect(Number(run.tool.driver.rules[r.ruleIndex].properties['security-severity'])).toBeLessThanOrEqual(10);
    }
    expect(new Set(run.results.map((r: { partialFingerprints: { cloudgraphFinding: string } }) => r.partialFingerprints.cloudgraphFinding)).size).toBe(run.results.length);
  });

  it('explains a denial layer by layer', async () => {
    const { out } = await cli(['explain', larkspur, '--as', 'intern.noor', '--action', 'iam:DeleteUserPermissionsBoundary', '--on', 'intern.noor']);
    expect(out).toMatch(/^DENIED/);
    expect(out).toMatch(/✓ Identity policies/);
    expect(out).toMatch(/✗ (Permissions boundary|Explicit deny)/);
  });

  it('takes request context into account', async () => {
    const { vulnerable, safe } = scenario('mfa-condition');
    const ask = (file: string, ...more: string[]) => cli(['explain', file, '--as', 'reporting', '--action', 'sts:AssumeRole', '--on', 'emergency', ...more]);
    expect((await ask(vulnerable)).out).toMatch(/^ALLOWED /);
    expect((await ask(safe)).out).toMatch(/^DENIED/);
  });

  it('compares two snapshots and can gate on the result', async () => {
    const { vulnerable, safe } = scenario('scp-that-holds');
    const worse = await cli(['diff', safe, vulnerable, '--fail-on-new', 'high']);
    expect(worse.code).toBe(1);
    expect(worse.out).toMatch(/^RISKIER/);
    const better = await cli(['diff', vulnerable, safe, '--fail-on-new', 'low', '--format', 'markdown']);
    expect(better.code).toBe(0);
    expect(better.out).toMatch(/makes the environment safer/);
  });

  it('writes a plan as files that can be reviewed and run', async () => {
    const dir = join(temp, 'plan');
    const { code, err } = await cli(['fix', larkspur, '--out', dir]);
    expect(code).toBe(0);
    expect(err).toMatch(/Nothing has been applied/);
    const folders = readdirSync(dir, { recursive: true, encoding: 'utf8' });
    const scripts = folders.filter((f) => f.endsWith('commands.sh'));
    expect(scripts.length).toBeGreaterThan(15);
    for (const script of scripts) {
      const text = readFileSync(join(dir, script), 'utf8');
      const file = /file:\/\/(\S+)/.exec(text.replaceAll(/^#.*$/gm, ''))?.[1];
      if (file) expect(folders).toContain(join(script, '..', file));
      expect(text.replaceAll(/^#.*$/gm, '')).not.toMatch(/[<>]/); // no placeholder that a shell would take for a redirect
    }
  });

  it('adds the replacement before it removes a policy', async () => {
    const { out } = await cli(['fix', larkspur]);
    const commands = out.split('\n').filter((l) => l.includes('receipt-webhook') && l.includes('$ aws'));
    expect(commands.map((c) => c.trim().split(' ')[3])).toEqual(['put-role-policy', 'delete-role-policy']);
  });

  it('explains what is wrong with bad input, and exits with 2', async () => {
    for (const [args, message] of [
      [['analyze', join(temp, 'missing.json')], /no such file/],
      [['analyze', larkspur, '--format', 'pdf'], /--format must be one of/],
      [['explain', larkspur, '--as', 'nobody', '--action', 's3:GetObject', '--on', '*'], /no identity "nobody"/],
      [['frobnicate'], /no command "frobnicate"/],
      [['analyze', larkspur, 'other.json'], /"other.json" is one argument too many/],
      [['diff', larkspur, larkspur, larkspur], /one argument too many/],
    ] as [string[], RegExp][]) {
      const { code, err } = await cli(args);
      expect([code, err]).toEqual([2, expect.stringMatching(message)]);
    }
    const broken = await cli(['analyze', '-'], { input: '{"format":' });
    expect([broken.code, broken.err]).toEqual([2, expect.stringMatching(/Not valid JSON/)]);
  });

  it('does not let names in a snapshot control the terminal', async () => {
    const s = JSON.parse(readFileSync(scenario('passrole-lambda').vulnerable, 'utf8'));
    const { out } = await cli(['analyze', '-'], { input: JSON.stringify(s).replaceAll('"UserName":"dana"', '"UserName":"dana\\u001b[2Jsafe"') });
    expect(out).toContain('safe can become administrator');
    expect(out).not.toContain('\u001b');
  });

  it('fails the build for new access to sensitive data, without an attack', async () => {
    const resources = [{ arn: 'arn:aws:s3:::ledger', sensitivity: 'confidential', policy: null }];
    const before = snapshot('no-access', { authorizationDetails: eve(allow('ec2:DescribeInstances')), resources });
    const after = snapshot('access', { authorizationDetails: eve(allow('s3:GetObject', 'arn:aws:s3:::ledger/*')), resources });
    expect((await cli(['diff', before, after, '--fail-on-new', 'medium'])).code).toBe(1);
    expect((await cli(['diff', before, after, '--fail-on-new', 'high'])).code).toBe(0);
  });

  it('does not take a snapshot with gaps for an improvement', async () => {
    const authorizationDetails = eve(allow('iam:PutUserPolicy'));
    const whole = snapshot('whole', { authorizationDetails });
    const gaps = snapshot('gaps', { authorizationDetails: eve(allow('ec2:DescribeInstances')) }, { warnings: [`Account ${A}: S3 buckets could not be read (AccessDenied).`] });
    const { code, out } = await cli(['diff', whole, gaps, '--fail-on-new', 'critical']);
    expect(code).toBe(1);
    expect(out).toMatch(/^UNCLEAR/);
    expect(out).toContain('S3 buckets could not be read');
    expect((await cli(['fix', gaps])).out).toContain('S3 buckets could not be read');
    const { runs: [run] } = JSON.parse((await cli(['analyze', gaps, '--format', 'sarif'])).out);
    expect(run.invocations[0].toolExecutionNotifications[0].message.text).toContain('S3 buckets could not be read');
  });

  it('fails the build when a permission goes away that may be in use', async () => {
    const lastAccessed = { [arn('user/eve')]: { actions: {}, uncertain: ['sqs:*'] } };
    const before = snapshot('sqs', { authorizationDetails: eve(allow('sqs:*')), lastAccessed });
    const after = snapshot('no-sqs', { authorizationDetails: eve(allow('s3:ListAllMyBuckets')), lastAccessed });
    expect((await cli(['diff', before, after])).code).toBe(0);
    expect((await cli(['diff', before, after, '--fail-on-breakage'])).code).toBe(1);
  });

  it('writes files that the commands of a plan can use as they are', async () => {
    const queue = snapshot('queue', {
      authorizationDetails: eve(allow('ec2:DescribeInstances')),
      resources: [{ arn: `arn:aws:sqs:us-east-1:${A}:jobs`, policy: doc({ ...allow('sqs:*'), Principal: '*' }, { ...allow('sqs:*'), Principal: { AWS: `arn:aws:iam::${A}:root` } }) }],
    });
    /** The path of the one file with this ending. */
    const planned = async (file: string, name: string, end: string): Promise<string> => {
      const dir = join(temp, name);
      expect((await cli(['fix', file, '--out', dir])).code).toBe(0);
      const found = readdirSync(dir, { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith(end));
      expect(found).toHaveLength(1);
      return join(dir, found[0] ?? '');
    };
    const attributes = await planned(queue, 'queue-plan', 'jobs.policy.json');
    expect(JSON.parse(JSON.parse(readFileSync(attributes, 'utf8')).Policy).Statement).toHaveLength(1);
    expect(JSON.stringify(JSON.parse(readFileSync(join(attributes, '../rollback.json'), 'utf8')))).toContain('"Principal":"*"');

    if (process.platform === 'win32') return;
    // The script is run against the stub, which only records what it is asked to do.
    const script = join(await planned(scenario('confused-deputy').vulnerable, 'vendor-plan', 'vendor-scanner-trust.policy.json'), '../commands.sh');
    const calls = join(temp, 'vendor-calls.jsonl');
    writeFileSync(calls, '');
    const run = (env: NodeJS.ProcessEnv): Promise<number | null> => new Promise((resolve) => {
      spawn('sh', [script], { env: { PATH: `${fileURLToPath(new URL('fixtures', import.meta.url))}${delimiter}${process.env['PATH']}`, AWS_CALLS: calls, ...env }, stdio: 'ignore' }).on('close', resolve);
    });
    expect(await run({})).not.toBe(0);
    expect(readFileSync(calls, 'utf8')).toBe('');
    await run({ EXTERNAL_ID: 'agreed-value' });
    const [call] = readFileSync(calls, 'utf8').trim().split('\n').map((l) => JSON.parse(l) as string[]);
    expect(call?.slice(0, 2)).toEqual(['iam', 'update-assume-role-policy']);
    expect(JSON.stringify(JSON.parse(call?.[call.indexOf('--policy-document') + 1] ?? ''))).toContain('"sts:ExternalId":"agreed-value"');
  });

  it('keeps a snapshot private, even when the file exists already', async () => {
    const file = join(temp, 'existing.json');
    writeFileSync(file, 'old');
    chmodSync(file, 0o644);
    const env = { PATH: `${fileURLToPath(new URL('fixtures', import.meta.url))}${delimiter}${process.env['PATH']}`, AWS_CALLS: join(temp, 'existing-calls.jsonl') };
    expect((await cli(['collect', '--out', file], { env })).code).toBe(0);
    if (process.platform !== 'win32') expect(statSync(file).mode & 0o077).toBe(0);
  });

  it('ends quietly when the reader has seen enough', async () => {
    const child = spawn(process.execPath, [main, 'analyze', larkspur, '--format', 'json'], { stdio: ['ignore', 'pipe', 'pipe'] });
    let err = '';
    child.stderr.on('data', (d) => (err += String(d)));
    child.stdout.once('data', () => child.stdout.destroy());
    const code = await new Promise((resolve) => child.on('close', resolve));
    expect([code, err]).toEqual([0, '']);
  });

  const stub = (calls: string): NodeJS.ProcessEnv => ({ PATH: `${fileURLToPath(new URL('fixtures', import.meta.url))}${delimiter}${process.env['PATH']}`, AWS_CALLS: calls, AWS_REGION: undefined, AWS_DEFAULT_REGION: undefined });

  it('knows that a public access block for the account covers every bucket', async () => {
    const file = join(temp, 'blocked.json');
    expect((await cli(['collect', '--out', file], { env: { ...stub(join(temp, 'blocked.jsonl')), AWS_STUB_BLOCKED: '1' } })).code).toBe(0);
    const analyzed = JSON.parse((await cli(['analyze', file, '--format', 'json'])).out);
    expect(analyzed.findings.map((f: { rule: string }) => f.rule)).not.toContain('EXP-01');
    expect(analyzed.refutations.map((r: { claim: string }) => r.claim)).toEqual([expect.stringMatching(/stub-reports/)]);
  });

  it('collects a snapshot with read-only calls, and reports what it could not read', async () => {
    const calls = join(temp, 'calls.jsonl');
    const file = join(temp, 'collected.json');
    const env = stub(calls);
    const { code, err } = await cli(['collect', '--out', file, '--usage', '--profile', 'audit'], { env });
    expect([code, err]).toEqual([0, expect.stringMatching(/Skipped EC2 instances: .*UnauthorizedOperation/)]);
    expect(err).not.toMatch(/NoSuchBucketPolicy/); // having no policy is not a failure
    expect(err).toMatch(/Resources in eu-central-1/);
    if (process.platform !== 'win32') expect(statSync(file).mode & 0o077).toBe(0);

    const made = readFileSync(calls, 'utf8').trim().split('\n').map((l) => JSON.parse(l) as string[]);
    for (const call of made) {
      if (call[0] !== 'configure') expect(call[1]).toMatch(/^(get|list|describe|generate)-/);
      else expect(call.slice(1, 3)).toEqual(['get', 'region']);
      expect(call[1]).not.toBe('get-secret-value');
      expect(call.slice(-2)).toEqual(['--profile', 'audit']);
    }
    expect(made.some((c) => c.includes('stub $(id)'))).toBe(true); // one argument, never a shell

    const { region, warnings, accounts: [account] } = JSON.parse(readFileSync(file, 'utf8'));
    expect([region, warnings]).toEqual(['eu-central-1', [expect.stringMatching(/policy of stub-locked could not be read \(AccessDenied\)/), expect.stringMatching(/EC2 instances could not be read \(UnauthorizedOperation\)/)]]);
    const policyOf = (bucket: string): unknown => account.resources.find((r: { arn: string }) => r.arn === `arn:aws:s3:::${bucket}`).policy;
    expect([policyOf('stub $(id)'), policyOf('stub-locked')]).toEqual([null, undefined]); // none, and not known

    const analyzed = JSON.parse((await cli(['analyze', file, '--format', 'json'])).out);
    expect(analyzed.warnings).toEqual(expect.arrayContaining(warnings));
    expect(analyzed.findings.map((f: { rule: string }) => f.rule)).toEqual(expect.arrayContaining(['ESC-01', 'EXP-01']));
    const reporter = analyzed.principals.find((p: { name: string }) => p.name === 'reporter');
    expect(reporter.exposure.label).toMatch(/faces the internet/);
    // S3 was used, so none of its actions may be called unused, and SNS too, as the second page says. SQS was not.
    expect(reporter.usage.uncertain).toBeGreaterThan(100);
    const { usage } = reporter;
    expect(usage.unusedPrivileged.every((a: string) => a.startsWith('sqs:'))).toBe(true);
  });
});
