import type { Bundle } from '../model/bundle.ts';
import type { RawStatement } from '../policy/document.ts';
import { AccountBuilder, allow, deny, policy, service, trusts } from './builder.ts';

/** Mulberry32: small, fast and the same on every platform, which is all a reproducible benchmark needs. */
export function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export interface GenerateOptions {
  principals: number;
  seed?: number;
  /** Principals per account. */
  accountSize?: number;
}

/**
 * Generates an organization of any size with a realistic mix: mostly narrow workload roles, some people and
 * pipelines, a few over-privileged identities, and guardrails that stop part of what those could do.
 */
export function generateOrganization({ principals, seed = 1, accountSize = 100 }: GenerateOptions): Bundle {
  const next = random(seed);
  const pick = <T>(list: readonly T[]): T => list[Math.floor(next() * list.length)] as T;
  const chance = (p: number): boolean => next() < p;
  const asOf = '2026-12-01T09:00:00Z';
  const count = Math.max(1, Math.round(principals / accountSize));
  const accounts = Array.from({ length: count }, (_, i) => new AccountBuilder(String(100000000000 + i * 7919), `account-${i}`, pick(['production', 'production', 'staging', 'development', 'shared'] as const), asOf));
  const authorizedAdmins: string[] = [];
  const names = new Map(accounts.map((a) => [a, [] as string[]]));

  accounts.forEach((a, index) => {
    const size = Math.max(4, Math.floor(principals / count) + (index < principals % count ? 1 : 0));
    const mine = names.get(a) as string[];
    const admin = a.awsManaged('AdministratorAccess', { Version: '2012-10-17', Statement: { Effect: 'Allow', Action: '*', Resource: '*' } });
    const boundary = a.managed('workload-boundary', policy(allow('Workloads', ['s3:*', 'dynamodb:*', 'sqs:*', 'logs:*', 'lambda:*', 'iam:PassRole'])));
    const shared = Array.from({ length: 6 }, (_, i) => a.managed(`shared-${i}`, policy(...Array.from({ length: 1 + Math.floor(next() * 4) }, (_, j) => statement(a, j)))));
    const key = a.resource(a.at('kms', `key/${index}`), { type: 'kms:key', policy: policy({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${a.id}:root` }, Action: 'kms:*', Resource: '*' }) });
    const buckets = Array.from({ length: Math.ceil(size / 6) }, (_, i) =>
      a.bucket(`gen-${a.id}-${i}`, { sensitivity: pick(['internal', 'internal', 'confidential', 'restricted'] as const), ...(chance(0.4) ? { kmsKey: key } : {}) }));
    const secrets = Array.from({ length: Math.ceil(size / 10) }, (_, i) => a.resource(a.at('secretsmanager', `secret:app-${i}-AbCdEf`), {}));

    for (let i = 0; i < size; i++) {
      const roll = next();
      const statements = Array.from({ length: 1 + Math.floor(next() * 3) }, (_, j) => statement(a, j, buckets, secrets));
      const base = {
        inline: { access: policy(...statements) },
        ...(chance(0.35) ? { attach: [pick(shared)] } : {}),
        ...(chance(0.2) ? { boundary } : {}),
      };
      if (roll < 0.02) {
        const arn = a.role(`admin-${i}`, { trust: service(pick(['lambda', 'cloudformation', 'ec2'])), attach: [admin] });
        if (chance(0.5)) authorizedAdmins.push(arn);
        mine.push(arn);
      } else if (roll < 0.2) mine.push(a.user(`user-${i}`, { ...base, password: chance(0.7), mfa: chance(0.8), keys: chance(0.4) ? [{ age: Math.floor(next() * 500), used: Math.floor(next() * 30) }] : [] }));
      else {
        const kind = next();
        const trust = kind < 0.75 || mine.length === 0 ? service(pick(['lambda', 'ec2', 'ecs-tasks', 'codebuild', 'glue'])) : kind < 0.85 ? trusts({ AWS: `arn:aws:iam::${a.id}:root` }) : trusts({ AWS: pick(names.get(pick(accounts.slice(0, index + 1))) as string[]) ?? `arn:aws:iam::${a.id}:root` });
        const arn = a.role(`role-${i}`, { ...base, trust, lastUsed: Math.floor(next() * 200) });
        mine.push(arn);
        if (kind < 0.3) a.resource(a.at('lambda', `function:fn-${i}`), { role: arn, internetFacing: chance(0.1) });
        else if (kind < 0.4) a.resource(a.at('ec2', `instance/i-${i}`), { type: 'ec2:instance', role: arn });
      }
    }
  });

  function statement(a: AccountBuilder, j: number, buckets: string[] = [], secrets: string[] = []): RawStatement {
    const bucket = buckets.length ? `${pick(buckets)}/*` : `arn:aws:s3:::gen-${a.id}-*/*`;
    const roll = next();
    const sid = `S${j}`;
    if (roll < 0.35) return allow(sid, ['s3:GetObject', 's3:PutObject'], bucket);
    if (roll < 0.5) return allow(sid, ['dynamodb:GetItem', 'dynamodb:Query', 'dynamodb:PutItem'], a.at('dynamodb', `table/t-${Math.floor(next() * 20)}`));
    if (roll < 0.62) return allow(sid, ['logs:CreateLogStream', 'logs:PutLogEvents']);
    if (roll < 0.72) return allow(sid, 'secretsmanager:GetSecretValue', secrets.length ? pick(secrets) : a.at('secretsmanager', 'secret:app-*'));
    if (roll < 0.8) return allow(sid, ['ec2:Describe*', 'cloudwatch:Get*', 'cloudwatch:List*']);
    if (roll < 0.86) return allow(sid, 'kms:Decrypt', '*', { StringEquals: { 'kms:ViaService': 's3.us-east-1.amazonaws.com' } });
    if (roll < 0.9) return allow(sid, ['lambda:UpdateFunctionCode', 'lambda:InvokeFunction'], a.at('lambda', `function:fn-${Math.floor(next() * 40)}`));
    if (roll < 0.93) return allow(sid, ['lambda:CreateFunction', 'lambda:InvokeFunction', 'iam:PassRole'], chance(0.3) ? '*' : a.arn('role', `role-${Math.floor(next() * 50)}`));
    if (roll < 0.95) return allow(sid, 'sts:AssumeRole', a.arn('role', `role-${Math.floor(next() * 9)}*`), chance(0.5) ? { Bool: { 'aws:MultiFactorAuthPresent': 'true' } } : undefined);
    if (roll < 0.965) return allow(sid, ['iam:PutRolePolicy', 'iam:AttachRolePolicy'], a.arn('role', `role-${Math.floor(next() * 9)}*`));
    if (roll < 0.985) return allow(sid, 's3:*');
    return deny(sid, ['s3:DeleteBucket', 'iam:CreateUser']);
  }

  return {
    format: 'cloudgraph/v1', name: `Generated organization (${principals} principals, seed ${seed})`, asOf, region: 'us-east-1',
    organization: {
      id: 'o-generated', managementAccountId: '000000000000',
      policies: [
        { id: 'p-full', name: 'FullAWSAccess', type: 'SERVICE_CONTROL_POLICY', document: policy(allow('Full', '*')) },
        { id: 'p-guard', name: 'guardrails', type: 'SERVICE_CONTROL_POLICY', document: policy(deny('Region', ['ec2:*', 'lambda:*'], '*', { StringNotEquals: { 'aws:RequestedRegion': ['us-east-1', 'eu-west-1'] } }), deny('Users', ['iam:CreateUser', 'iam:CreateAccessKey'])) },
      ],
      root: { id: 'r-gen', name: 'Root', policies: ['p-full'], units: [{ id: 'ou-gen', name: 'Workloads', policies: ['p-full', 'p-guard'], accounts: accounts.map((a) => ({ id: a.id, policies: ['p-full'] })) }] },
    },
    accounts: accounts.map((a) => a.build()),
    intent: { authorizedAdmins },
  };
}
