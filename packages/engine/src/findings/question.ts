import type { AttackEngine } from '../attack/engine.ts';
import { DATA_ACCESS } from '../attack/techniques.ts';
import type { Environment } from '../model/types.ts';
import type { Decision, LayerTrace, Query, Requirement } from '../policy/authorizer.ts';

/** One request that AWS has to allow for the call to succeed. */
export interface Part {
  decision: Decision;
  layers: LayerTrace[];
}

export interface Reply {
  verdict: 'allow' | 'conditional' | 'deny';
  requirements: Requirement[];
  request: Part;
  /** Set when the data is encrypted with a customer-managed key. AWS then checks that the caller may decrypt, too. */
  decrypt: (Part & { key: string }) | null;
}

/**
 * Answers "can they do this?" for a single call. Reading encrypted data takes two permissions, and the second one is
 * easy to forget: s3:GetObject alone returns an error when the caller may not use the key.
 */
export function answer({ env, engine }: { env: Environment; engine: AttackEngine }, query: Query): Reply {
  const request = engine.auth.explain(query);
  const action = query.action.toLowerCase();
  const resource = [...env.resources.values()].find((r) => {
    const access = DATA_ACCESS[r.type];
    if (!r.kmsKey || !access?.read.some((a) => a.toLowerCase() === action)) return false;
    return access.resource === '@' ? query.resource === r.arn : query.resource.startsWith(`${r.arn}/`);
  });
  const via = resource && DATA_ACCESS[resource.type]?.via;
  const decrypt = resource?.kmsKey
    ? { key: resource.kmsKey, ...engine.auth.explain({ ...query, action: 'kms:Decrypt', resource: resource.kmsKey, context: { ...query.context, 'kms:ViaService': `${via}.${resource.region}.amazonaws.com` } }) }
    : null;
  const parts = decrypt ? [request, decrypt] : [request];
  const requirements = parts.flatMap((p) => p.decision.requirements).filter((r, i, all) => all.findIndex((o) => o.key === r.key && o.value === r.value) === i);
  const verdicts = parts.map((p) => p.decision.verdict);
  return { verdict: verdicts.includes('deny') ? 'deny' : verdicts.includes('conditional') ? 'conditional' : 'allow', requirements, request, decrypt };
}
