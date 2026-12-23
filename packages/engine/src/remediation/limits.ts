import type { AttachedPolicy, Environment, ManagedPolicy } from '../model/types.ts';
import type { PolicyDocument, RawStatement } from '../policy/document.ts';

/**
 * Sizes in characters above which IAM refuses a policy. The inline policies of an identity share one limit.
 * The limits for managed and inline policies are fixed. The one for trust policies is the default, and can be raised.
 */
const INLINE = { user: 2048, group: 5120, role: 10_240 };
const MANAGED = 6144;
const TRUST = 2048;

/** IAM does not count white space, and this format has none outside of values. */
const sizeOf = (documents: readonly (PolicyDocument | undefined)[]): number => documents.reduce((n, d) => n + (d ? JSON.stringify(d).length : 0), 0);

export const inlineFits = (kind: keyof typeof INLINE, policies: readonly { document: PolicyDocument }[]): boolean => sizeOf(policies.map((p) => p.document)) <= INLINE[kind];

export const defaultDocument = (p: ManagedPolicy | undefined): PolicyDocument | undefined => p?.versions.find((v) => v.id === p.defaultVersionId)?.document;

/** Whether a change makes a policy grow beyond what IAM accepts. */
export function exceedsLimits(before: Environment, after: Environment): boolean {
  const grows = (limit: number, old: readonly (PolicyDocument | undefined)[], now: readonly (PolicyDocument | undefined)[]): boolean => sizeOf(now) > Math.max(limit, sizeOf(old));
  const documents = (list: readonly AttachedPolicy[] | undefined): PolicyDocument[] => (list ?? []).map((p) => p.document);
  for (const [arn, p] of after.principals) {
    const old = before.principals.get(arn);
    if (p !== old && (grows(INLINE[p.kind], documents(old?.inline), documents(p.inline)) || grows(TRUST, [old?.trust?.document], [p.trust?.document]))) return true;
  }
  for (const [arn, g] of after.groups) if (g !== before.groups.get(arn) && grows(INLINE.group, documents(before.groups.get(arn)?.inline), documents(g.inline))) return true;
  for (const [arn, p] of after.managedPolicies) if (p !== before.managedPolicies.get(arn) && grows(MANAGED, [defaultDocument(before.managedPolicies.get(arn))], [defaultDocument(p)])) return true;
  return false;
}

/** IAM refuses a policy in which two statements have the same Sid. Later ones get a number. */
export function uniqueSids(statements: readonly RawStatement[]): RawStatement[] {
  const taken = new Set(statements.flatMap((s) => s.Sid ?? []));
  const seen = new Set<string>();
  return statements.map((s) => {
    if (s.Sid === undefined || !seen.has(s.Sid)) {
      if (s.Sid !== undefined) seen.add(s.Sid);
      return s;
    }
    let n = 2;
    while (taken.has(`${s.Sid}${n}`)) n++;
    taken.add(`${s.Sid}${n}`);
    return { ...s, Sid: `${s.Sid}${n}` };
  });
}
