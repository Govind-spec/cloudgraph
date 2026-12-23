import { allActions, expandAction, type CatalogAction } from '../catalog/catalog.ts';
import type { AttackEngine } from '../attack/engine.ts';
import type { Principal } from '../model/types.ts';
import { baseState, compilePolicy, type Decision, type StatementHit } from '../policy/authorizer.ts';
import { asArray, type Statement } from '../policy/document.ts';

/**
 * Which documented actions a principal is granted, at the level of actions rather than individual resources.
 * An action counts when some identity statement allows it and no guardrail rules it out everywhere.
 */
export function grantedActions(engine: AttackEngine, principal: Principal): Set<CatalogAction> {
  const { env, auth } = engine;
  const policies = auth.identityPolicies(baseState(principal));
  const statements = policies.flatMap((p) => p.statements);
  const granted = actionsAllowedBy(statements) ?? new Set(allActions());

  const layers: Statement[][] = [];
  if (principal.boundary) {
    const boundary = env.managedPolicies.get(principal.boundary);
    const version = boundary?.versions.find((v) => v.id === boundary.defaultVersionId);
    layers.push(boundary && version ? [...compilePolicy({ ref: { id: boundary.arn, name: boundary.name, kind: 'boundary' }, document: version.document }).statements] : []);
  }
  const account = env.accounts.get(principal.accountId);
  if (account && !account.isManagement && !principal.serviceLinked) {
    for (const level of account.scps) layers.push(level.policies.flatMap((p) => [...compilePolicy(p).statements]));
  }
  for (const layer of layers) {
    const permitted = actionsAllowedBy(layer);
    if (permitted) for (const a of granted) if (!permitted.has(a)) granted.delete(a);
  }
  for (const s of [...statements, ...layers.flat()]) {
    if (s.effect === 'Deny' && s.actions && s.conditions.length === 0 && asArray(s.raw.Resource).includes('*')) {
      for (const a of asArray(s.raw.Action).flatMap(expandAction)) granted.delete(a);
    }
  }
  return granted;
}

/** The union of all Allow statements, or null when it is every action. */
function actionsAllowedBy(statements: readonly Statement[]): Set<CatalogAction> | null {
  const allows = statements.filter((s) => s.effect === 'Allow');
  if (allows.some((s) => asArray(s.raw.Action).includes('*'))) return null;
  const result = new Set<CatalogAction>();
  for (const s of allows) {
    if (s.actions) for (const a of asArray(s.raw.Action).flatMap(expandAction)) result.add(a);
    else {
      const excluded = new Set(asArray(s.raw.NotAction).flatMap(expandAction));
      for (const a of allActions()) if (!excluded.has(a)) result.add(a);
    }
  }
  return result;
}

/** A resource nobody has, in any region: allowed only when the permission is not limited to particular resources. */
export function probeArn(action: string, account: string): string {
  const [service = '', name = ''] = action.split(':');
  const at = (resource: string): string => `arn:aws:${service}:*:${account}:${resource}`;
  switch (service) {
    case 's3':
      return name.includes('Object') ? 'arn:aws:s3:::cloudgraph-probe/object' : 'arn:aws:s3:::cloudgraph-probe';
    case 'iam':
      return `arn:aws:iam::${account}:role/cloudgraph-probe`;
    case 'ec2':
      return 'arn:aws:ec2:*::snapshot/snap-cloudgraph';
    case 'rds':
      return at(name.includes('Snapshot') ? 'snapshot:cloudgraph-probe' : name.includes('Cluster') ? 'cluster:cloudgraph-probe' : 'db:cloudgraph-probe');
    case 'dynamodb':
      return at(name.includes('Backup') ? 'table/cloudgraph-probe/backup/1' : 'table/cloudgraph-probe');
    case 'cloudtrail':
      return at('trail/cloudgraph-probe');
    case 'guardduty':
      return at('detector/cloudgraph-probe');
    case 'secretsmanager':
      return at('secret:cloudgraph-probe');
    case 'backup':
      return at('recovery-point:cloudgraph-probe');
    default:
      return '*';
  }
}

/** Decides an action against the probe resource of its service. */
export const probe = (engine: AttackEngine, principal: Principal, action: string): Decision =>
  engine.auth.decide({
    subject: { type: 'principal', state: baseState(principal) },
    action,
    resource: probeArn(action, principal.accountId),
  });

/** Allow statements that match a predicate, for every policy that applies to the principal. */
export const allowStatements = (engine: AttackEngine, principal: Principal, test: (s: Statement) => boolean): StatementHit[] =>
  engine.auth
    .identityPolicies(baseState(principal))
    .flatMap((p) => p.statements)
    .filter((s) => s.effect === 'Allow' && test(s))
    .map((statement) => ({ statement, layer: 'identity' as const }));
