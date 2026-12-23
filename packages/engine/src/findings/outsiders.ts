import type { Environment } from '../model/types.ts';
import { parseArn } from '../policy/arn.ts';
import type { Subject } from '../policy/authorizer.ts';
import { asArray, type RawStatement } from '../policy/document.ts';
import { matches, parsePattern, sample } from '../policy/pattern.ts';

/** An account nobody mentions anywhere. Whatever it can do, every AWS customer can do. */
export const ANY_ACCOUNT = '999999999999';

/** Condition keys whose values say which accounts a statement is meant for. */
const ACCOUNT_KEYS = new Set(['aws:principalaccount', 'aws:principalarn', 'kms:calleraccount']);

interface PublicProvider {
  name: string;
  /** Subject of a token that an attacker can obtain with an account of their own. */
  subject: string;
  /** The leading part of the subject that identifies the owner. Only a wildcard inside it can be exploited from outside. */
  owner: RegExp;
}

/** Identity providers that issue tokens to anyone who signs up. */
export const PUBLIC_PROVIDERS: Record<string, PublicProvider> = {
  'token.actions.githubusercontent.com': {
    name: 'GitHub Actions',
    subject: 'repo:attacker-org/attacker-repo:ref:refs/heads/main', owner: /^repo:([^/:]*)(?=[/:]|$)/,
  },
  'gitlab.com': {
    name: 'GitLab',
    subject: 'project_path:attacker-org/attacker-repo:ref_type:branch:ref:main', owner: /^project_path:([^/:]*)(?=[/:]|$)/,
  },
  'app.terraform.io': {
    name: 'HCP Terraform',
    subject: 'organization:attacker-org:project:p:workspace:w:run_phase:apply', owner: /^organization:([^:]*)(?=:|$)/,
  },
};

export const providerHost = (arn: string): string => arn.slice(arn.indexOf('oidc-provider/') + 'oidc-provider/'.length);

/** Subjects from outside the environment that some policy could let in. */
export function outsiders(env: Environment): Subject[] {
  // Foreign accounts, and the principals in them that a policy names.
  const accounts = new Map<string, Set<string>>([[ANY_ACCOUNT, new Set()]]);
  const federated = new Map<string, Set<string>>();
  const add = (value: string): void => {
    const arn = parseArn(value);
    const id = arn?.account ?? value;
    if (!/^\d{12}$/.test(id) || env.accounts.has(id)) return;
    let principals = accounts.get(id);
    if (!principals) accounts.set(id, (principals = new Set()));
    if (arn && arn.resource !== 'root' && !/[*?]/.test(value)) principals.add(value);
  };
  const mention = (s: RawStatement): void => {
    if (s.Principal && typeof s.Principal === 'object') asArray(s.Principal['AWS']).forEach(add);
    for (const block of Object.values(s.Condition ?? {})) {
      for (const [key, value] of Object.entries(block)) {
        if (ACCOUNT_KEYS.has(key.toLowerCase())) asArray(value).map(String).forEach(add);
      }
    }
  };
  for (const role of env.principals.values()) {
    for (const s of role.trust ? asArray(role.trust.document.Statement) : []) {
      mention(s);
      if (s.Effect !== 'Allow' || !s.Principal || typeof s.Principal !== 'object') continue;
      for (const arn of asArray(s.Principal['Federated'])) {
        const host = providerHost(arn);
        const provider = PUBLIC_PROVIDERS[host];
        if (!provider) continue;
        let subjects = federated.get(arn);
        if (!subjects) federated.set(arn, (subjects = new Set([provider.subject])));
        for (const pattern of subjectPatterns(s.Condition, host)) {
          const forged = forgeSubject(pattern, provider);
          if (forged) subjects.add(forged);
        }
      }
    }
  }
  for (const r of env.resources.values()) for (const s of r.policy ? asArray(r.policy.document.Statement) : []) mention(s);

  const result: Subject[] = [{ type: 'anonymous' }];
  for (const [accountId, principals] of accounts) {
    result.push({ type: 'external', accountId });
    for (const arn of principals) result.push({ type: 'external', accountId, arn });
  }
  for (const [provider, subjects] of federated) {
    const host = providerHost(provider);
    // The audience is left open: whoever requests a token chooses it.
    for (const sub of subjects) result.push({ type: 'federated', provider, claims: { [`${host}:sub`]: sub } });
  }
  return result;
}

function subjectPatterns(condition: unknown, host: string): string[] {
  const patterns: string[] = [];
  for (const block of Object.values((condition ?? {}) as Record<string, Record<string, string | string[]>>)) {
    for (const [key, value] of Object.entries(block)) {
      if (key.toLowerCase() === `${host}:sub`) patterns.push(...asArray(value).map(String));
    }
  }
  return patterns;
}

/**
 * A subject that matches the trusted pattern but belongs to an attacker, or null when the owner is pinned.
 * `repo:acme*` is meant to say "our repositories" and also matches `repo:acme-evil/x`.
 */
export function forgeSubject(pattern: string, provider: PublicProvider): string | null {
  const owner = provider.owner.exec(pattern)?.[1];
  const open = owner === undefined ? /^[^/]*[*?]/.test(pattern) : /[*?]/.test(owner);
  if (!open) return null;
  const compiled = parsePattern(pattern, 'text');
  const candidates = [provider.subject.replace('attacker-org', (owner ?? '*').replaceAll('*', '-attacker').replaceAll('?', 'x')), sample(compiled, '-attacker/repo:ref:refs/heads/main')];
  return candidates.find((c) => matches(compiled, c)) ?? null;
}
