/**
 * Differential test: random policies and requests, decided by CloudGraph and by
 * @cloud-copilot/iam-simulate (an unrelated implementation of the same AWS documentation).
 *
 *   node crosscheck.ts [requests] [seed]
 *
 * Three claims are tested:
 *   strict     with a fully specified request context, both give the same answer
 *   witness    when CloudGraph says "allowed if …", the other simulator allows exactly that request
 *   refuted    when CloudGraph says no context can work, no sampled context does
 */
import { runSimulation, type Simulation } from '@cloud-copilot/iam-simulate';
import { ingest } from '../../packages/engine/src/model/ingest.ts';
import type { Bundle } from '../../packages/engine/src/model/bundle.ts';
import { Authorizer, baseState, type Query } from '../../packages/engine/src/policy/authorizer.ts';

const total = Number(process.argv[2] ?? 6000);
let state = Number(process.argv[3] ?? 20261223) >>> 0;
const random = (): number => {
  state = (state + 0x6d2b79f5) >>> 0;
  let t = state;
  t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
  return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
};
const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
const chance = (p: number): boolean => random() < p;
const some = <T>(list: readonly T[], max: number): T[] => {
  const out = new Set<T>();
  const n = 1 + Math.floor(random() * max);
  for (let i = 0; i < n; i++) out.add(pick(list));
  return [...out];
};
const maybeOne = <T>(list: T[]): T | T[] => (list.length === 1 && chance(0.5) ? (list[0] as T) : list);

const ME = '111111111111';
const THEM = '222222222222';
const userArn = `arn:aws:iam::${ME}:user/alice`;
const roleArn = `arn:aws:iam::${ME}:role/worker`;

interface Target {
  action: string;
  arn: string;
  /** ARN the resource policy is attached to */
  owner: string;
  actions: string[];
  resources: string[];
}
const targets = (account: string): Target[] => [
  {
    action: 's3:GetObject', arn: 'arn:aws:s3:::data/a/report.csv', owner: 'arn:aws:s3:::data',
    actions: ['s3:GetObject', 's3:Get*', 's3:*', '*', 's3:PutObject', 'S3:getobject', 's3:?etObject'],
    resources: ['*', 'arn:aws:s3:::data/*', 'arn:aws:s3:::data/a/*', 'arn:aws:s3:::data/b/*', 'arn:aws:s3:::*', 'arn:aws:s3:::data', 'arn:aws:s3:::data/${aws:username}/*', 'arn:aws:s3:::d?ta/a/*.csv'],
  },
  {
    action: 'sqs:SendMessage', arn: `arn:aws:sqs:us-east-1:${account}:jobs`, owner: `arn:aws:sqs:us-east-1:${account}:jobs`,
    actions: ['sqs:SendMessage', 'sqs:*', '*', 'sqs:ReceiveMessage', 'sqs:Send*'],
    resources: ['*', `arn:aws:sqs:us-east-1:${account}:jobs`, `arn:aws:sqs:*:${account}:*`, `arn:aws:sqs:us-east-1:${account}:other`],
  },
  {
    action: 'kms:Decrypt', arn: `arn:aws:kms:us-east-1:${account}:key/1234abcd-12ab-34cd-56ef-1234567890ab`, owner: `arn:aws:kms:us-east-1:${account}:key/1234abcd-12ab-34cd-56ef-1234567890ab`,
    actions: ['kms:Decrypt', 'kms:*', '*', 'kms:Encrypt'],
    resources: ['*', `arn:aws:kms:us-east-1:${account}:key/*`],
  },
  {
    action: 'sts:AssumeRole', arn: `arn:aws:iam::${account}:role/target`, owner: `arn:aws:iam::${account}:role/target`,
    actions: ['sts:AssumeRole', 'sts:*', '*', 'sts:TagSession'],
    resources: ['*', `arn:aws:iam::${account}:role/target`, `arn:aws:iam::${account}:role/*`, `arn:aws:iam::${account}:role/other`],
  },
  {
    action: 'dynamodb:GetItem', arn: `arn:aws:dynamodb:us-east-1:${ME}:table/orders`, owner: `arn:aws:dynamodb:us-east-1:${ME}:table/orders`,
    actions: ['dynamodb:GetItem', 'dynamodb:*', '*', 'dynamodb:PutItem'],
    resources: ['*', `arn:aws:dynamodb:*:${ME}:table/*`, `arn:aws:dynamodb:us-east-1:${ME}:table/orders`],
  },
];

/** Context keys that apply to every action, with the values the generator draws from. */
const KEYS: Record<string, string[]> = {
  'aws:SourceIp': ['203.0.113.10', '198.51.100.1', '10.1.2.3'],
  'aws:MultiFactorAuthPresent': ['true', 'false'],
  'aws:SourceVpce': ['vpce-1', 'vpce-2'],
  'aws:UserAgent': ['cli', 'console'],
  'aws:MultiFactorAuthAge': ['10', '4000'],
};
const conditions = (): Record<string, Record<string, string | string[]>> => {
  const out: Record<string, Record<string, string | string[]>> = {};
  for (let i = 0; i < 1 + (chance(0.3) ? 1 : 0); i++) {
    const [operator, key, values] = pick<[string, string, string[]]>([
      ['IpAddress', 'aws:SourceIp', ['203.0.113.0/24', '10.0.0.0/8', '10.1.0.0/16']],
      ['NotIpAddress', 'aws:SourceIp', ['203.0.113.0/24', '10.0.0.0/8']],
      ['NotIpAddressIfExists', 'aws:SourceIp', ['203.0.113.0/24', '10.0.0.0/8']],
      ['Bool', 'aws:MultiFactorAuthPresent', ['true', 'false']],
      ['BoolIfExists', 'aws:MultiFactorAuthPresent', ['true', 'false']],
      ['Null', 'aws:MultiFactorAuthPresent', ['true', 'false']],
      ['Null', 'aws:SourceVpce', ['true', 'false']],
      ['StringEquals', 'aws:SourceVpce', ['vpce-1', 'vpce-2']],
      ['StringNotEquals', 'aws:SourceVpce', ['vpce-1', 'vpce-2']],
      ['StringNotEqualsIfExists', 'aws:SourceVpce', ['vpce-1']],
      ['StringLike', 'aws:UserAgent', ['c*', '*sole', 'cl?']],
      ['StringNotLike', 'aws:UserAgent', ['c*', '*sole']],
      ['StringEqualsIgnoreCase', 'aws:UserAgent', ['CLI', 'Console']],
      ['NumericLessThan', 'aws:MultiFactorAuthAge', ['3600', '5']],
      ['NumericGreaterThanEquals', 'aws:MultiFactorAuthAge', ['10', '3600']],
      ['ArnLike', 'aws:PrincipalArn', [`arn:aws:iam::${ME}:user/*`, `arn:aws:iam::${ME}:role/*`, 'arn:aws:iam::*:user/bob']],
      ['StringEquals', 'aws:PrincipalAccount', [ME, THEM]],
      ['StringEquals', 'aws:PrincipalTag/team', ['blue', 'red']],
      ['StringNotEquals', 'aws:PrincipalTag/team', ['blue', 'red']],
    ]);
    (out[operator] ??= {})[key] = maybeOne(operator === 'Null' || operator.startsWith('Bool') ? [pick(values)] : some(values, 2));
  }
  return out;
};

const statement = (t: Target, effect: string, kind: 'identity' | 'resource' | 'trust', principal: string): Record<string, unknown> => {
  const s: Record<string, unknown> = { Effect: effect };
  if (chance(0.15) && kind !== 'trust') s['NotAction'] = maybeOne(some(t.actions.filter((a) => a !== '*'), 2));
  else s['Action'] = maybeOne(some(t.actions, 2));
  if (kind === 'trust') delete s['Resource'];
  else if (chance(0.12)) s['NotResource'] = maybeOne(some(t.resources.filter((r) => r !== '*'), 2));
  else s['Resource'] = maybeOne(some(t.resources, 2));
  if (kind !== 'identity') {
    const other = principal === userArn ? roleArn : userArn;
    const aws = some([principal, principal, `arn:aws:iam::${ME}:root`, ME, other, `arn:aws:iam::${THEM}:root`], 2);
    s['Principal'] = chance(0.15) ? '*' : { AWS: maybeOne(aws) };
  }
  if (chance(0.45)) s['Condition'] = conditions();
  return s;
};
const policy = (t: Target, kind: 'identity' | 'resource' | 'trust', principal: string, denyRate = 0.25): { Version: string; Statement: unknown[] } => ({
  Version: '2012-10-17',
  Statement: Array.from({ length: 1 + Math.floor(random() * 3) }, () => statement(t, chance(denyRate) ? 'Deny' : 'Allow', kind, principal)),
});

const stats = { strict: 0, allowed: 0, denied: 0, witness: 0, refuted: 0, skipped: 0 };
const mismatches: { claim: string; ours: string; theirs: string; case: unknown }[] = [];

for (let n = 0; n < total; n++) {
  const principal = pick([userArn, roleArn]);
  const t = pick(targets(chance(0.3) ? THEM : ME));
  const account = t.arn.includes(`:${THEM}:`) ? THEM : ME;
  const identity = Array.from({ length: Math.floor(random() * 3) }, () => policy(t, 'identity', principal));
  const boundary = chance(0.35) ? policy(t, 'identity', principal, 0.15) : null;
  const full = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] };
  const scps = chance(0.4) ? [[full], chance(0.6) ? [full, policy(t, 'identity', principal, 0.7)] : [policy(t, 'identity', principal, 0.2)]] : [];
  const isTrust = t.action === 'sts:AssumeRole';
  const needsPolicy = isTrust || t.action === 'kms:Decrypt';
  const resourcePolicy = needsPolicy || chance(0.55) ? policy(t, isTrust ? 'trust' : 'resource', principal, 0.2) : null;
  const team = pick(['blue', 'red', null]);

  const [kind, name] = principal.split(':').at(-1)!.split('/') as ['user' | 'role', string];
  const inline = identity.map((p, i) => ({ PolicyName: `p${i}`, PolicyDocument: p as never }));
  const shared = {
    Arn: principal,
    Tags: team ? [{ Key: 'team', Value: team }] : [],
    ...(boundary ? { PermissionsBoundary: { PermissionsBoundaryArn: `arn:aws:iam::${ME}:policy/boundary` } } : {}),
  };
  const targetRole = { RoleName: 'target', Arn: t.arn, AssumeRolePolicyDocument: resourcePolicy as never };
  const bundle: Bundle = {
    format: 'cloudgraph/v1', name: 'x', asOf: '2026-06-01T00:00:00Z',
    accounts: [ME, THEM].map((id) => ({
      id, name: id,
      authorizationDetails: {
        UserDetailList: id === ME && kind === 'user' ? [{ ...shared, UserName: name, UserPolicyList: inline }] : [],
        RoleDetailList: [
          ...(id === ME && kind === 'role' ? [{ ...shared, RoleName: name, RolePolicyList: inline, AssumeRolePolicyDocument: full as never }] : []),
          ...(isTrust && id === account ? [targetRole] : []),
        ],
        Policies: boundary && id === ME
          ? [{ PolicyName: 'boundary', Arn: `arn:aws:iam::${ME}:policy/boundary`, DefaultVersionId: 'v1', PolicyVersionList: [{ VersionId: 'v1', IsDefaultVersion: true, Document: boundary as never }] }]
          : [],
      },
      resources: !isTrust && id === account ? [{ arn: t.owner, policy: resourcePolicy as never }] : [],
    })),
    ...(scps.length
      ? {
          organization: {
            id: 'o-1', managementAccountId: '999999999999',
            policies: scps.flatMap((level, i) => level.map((d, j) => ({ id: `${i}-${j}`, name: `${i}-${j}`, type: 'SERVICE_CONTROL_POLICY' as const, document: d as never }))),
            root: { id: 'r', name: 'root', policies: scps[0]!.map((_, j) => `0-${j}`), units: [{ id: 'ou', name: 'ou', policies: scps[1]!.map((_, j) => `1-${j}`), accounts: [{ id: ME, policies: [] }] }] },
          },
        }
      : {}),
  };
  const env = ingest(bundle);
  if (env.warnings.some((w) => w.startsWith('Ignored'))) throw new Error(env.warnings.join('\n'));
  const authorizer = new Authorizer(env);

  const theirs = async (context: Record<string, string | null>): Promise<string> => {
    const contextVariables: Record<string, string> = {
      'aws:PrincipalArn': principal, 'aws:PrincipalAccount': ME, 'aws:SecureTransport': 'true',
      ...(kind === 'user' ? { 'aws:username': name } : {}),
      ...(team ? { 'aws:PrincipalTag/team': team } : {}),
    };
    for (const [k, v] of Object.entries(context)) if (v !== null) contextVariables[k] = v;
    const simulation: Simulation = {
      request: {
        principal: kind === 'user' ? principal : `arn:aws:sts::${ME}:assumed-role/${name}/session`,
        action: t.action, resource: { resource: t.arn, accountId: account }, contextVariables,
      },
      identityPolicies: identity.map((p, i) => ({ name: `p${i}`, policy: p })),
      serviceControlPolicies: scps.map((level, i) => ({ orgIdentifier: String(i), policies: level.map((p, j) => ({ name: `${i}-${j}`, policy: p })) })),
      resourceControlPolicies: [],
      ...(resourcePolicy ? { resourcePolicy } : {}),
      ...(boundary ? { permissionBoundaryPolicies: [{ name: 'b', policy: boundary }] } : {}),
    };
    const result = await runSimulation(simulation, {});
    if (result.resultType === 'error') return `error ${JSON.stringify(result.errors).slice(0, 300)}`;
    return (result as { overallResult: string }).overallResult === 'Allowed' ? 'allow' : 'deny';
  };
  const subject: Query['subject'] = { type: 'principal', state: baseState(env.principals.get(principal)!) };
  const ours = (context?: Record<string, string | null>) =>
    authorizer.decide({ subject, action: t.action, resource: t.arn, ...(context ? { context } : {}) });
  const sampleContext = (): Record<string, string | null> =>
    Object.fromEntries(Object.entries(KEYS).map(([k, values]) => [k, chance(0.35) ? null : pick(values)]));
  const describe = { principal, team, action: t.action, resource: t.arn, account, identity, boundary, scps: scps[1] ?? null, resourcePolicy };

  const context = sampleContext();
  const [mine, other] = [ours(context).verdict, await theirs(context)];
  if (other.startsWith('error')) {
    stats.skipped++;
    if (stats.skipped <= 2) console.log('skipped:', other);
    continue;
  }
  stats.strict++;
  if (other === 'allow') stats.allowed++;
  else stats.denied++;
  if (mine !== other) mismatches.push({ claim: 'strict', ours: mine, theirs: other, case: { ...describe, context } });

  const open = ours();
  if (open.verdict === 'deny') {
    stats.refuted++;
    for (let i = 0; i < 4; i++) {
      const c = sampleContext();
      // AssumeRole credentials "do not include MFA information", so for a role these are not possible.
      if (kind === 'role') c['aws:MultiFactorAuthPresent'] = c['aws:MultiFactorAuthAge'] = null;
      if ((await theirs(c)) === 'allow') {
        mismatches.push({ claim: 'refuted', ours: 'deny', theirs: 'allow', case: { ...describe, context: c } });
        break;
      }
    }
  } else if (open.requirements.length) {
    stats.witness++;
    const witness: Record<string, string | null> = { 'aws:SourceIp': '198.51.100.23' };
    for (const r of open.requirements) witness[r.key] = r.value;
    if ((await theirs(witness)) !== 'allow') mismatches.push({ claim: 'witness', ours: open.verdict, theirs: 'deny', case: { ...describe, witness } });
  }
}

console.log(`seed ${process.argv[3] ?? 20261223}`, stats);
const agreed = stats.strict + stats.witness + stats.refuted - mismatches.length;
console.log(`${agreed} of ${stats.strict + stats.witness + stats.refuted} checks agree`);
for (const claim of ['strict', 'witness', 'refuted']) {
  const list = mismatches.filter((m) => m.claim === claim);
  if (!list.length) continue;
  const smallest = list.sort((a, b) => JSON.stringify(a.case).length - JSON.stringify(b.case).length).slice(0, 2);
  console.log(`\n${list.length} ${claim} mismatches; smallest:`);
  for (const m of smallest) console.log(JSON.stringify(m, null, 1));
}
process.exitCode = mismatches.length ? 1 : 0;
