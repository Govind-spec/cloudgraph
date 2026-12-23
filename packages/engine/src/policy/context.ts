/**
 * Request context with explicit ignorance.
 *
 *   string[]    the key is present with these values
 *   null        the key is known to be absent
 *   undefined   the analysis does not know
 *
 * Distinguishing the last two is what lets the evaluator say "allowed if the caller
 * has MFA" instead of guessing.
 */
export type ContextValue = readonly string[] | null | undefined;

export interface ContextView {
  /** `key` must be lower case. */
  lookup(key: string): ContextValue;
}

/** Caller-supplied context. Scalars are accepted for convenience; `null` means "known absent". */
export type ContextInput = Record<string, string | number | boolean | readonly string[] | null>;

export interface ContextFacts {
  known: Iterable<[string, readonly string[] | null]>;
  /** Answers for keys that are not listed. */
  fallback?: (key: string) => ContextValue;
}

export class RequestContext implements ContextView {
  private facts: ContextFacts | (() => ContextFacts);
  private values: Map<string, readonly string[] | null> | null = null;

  /** Facts can be given as a function, because most requests are decided without looking at a single condition. */
  constructor(facts: ContextFacts | (() => ContextFacts) = { known: [] }) {
    this.facts = facts;
  }

  lookup(key: string): ContextValue {
    const value = this.all().get(key);
    return value !== undefined ? value : (this.facts as ContextFacts).fallback?.(key);
  }

  with(entries: readonly [string, readonly string[] | null][]): RequestContext {
    if (!entries.length) return this;
    const known = new Map(this.all());
    for (const [key, value] of entries) known.set(key, value);
    const next = new RequestContext({ ...(this.facts as ContextFacts), known });
    next.values = known;
    return next;
  }

  private all(): Map<string, readonly string[] | null> {
    if (!this.values) {
      if (typeof this.facts === 'function') this.facts = this.facts();
      this.values = new Map(this.facts.known);
    }
    return this.values;
  }
}

export function normalizeContext(input: ContextInput = {}): [string, readonly string[] | null][] {
  return Object.entries(input).map(([key, value]) => [
    key.toLowerCase(),
    value === null ? null : Array.isArray(value) ? value.map(String) : [String(value)],
  ]);
}

/**
 * Who decides the value of a condition key.
 *
 *   caller       a parameter of the request, so an attacker simply picks a value that works
 *   environment  a property of where or how the request is made (network, MFA, tags on data)
 *   secret       a value the caller must have been given
 */
export type KeyControl = 'caller' | 'environment' | 'secret';

const CALLER_KEYS = new Set([
  'aws:requestedregion', 'aws:tagkeys', 'aws:useragent', 'aws:referer', 'aws:sourceidentity',
  'iam:policyarn', 'iam:permissionsboundary', 'iam:passedtoservice', 'iam:awsservicename', 'iam:associatedresourcearn',
  'sts:rolesessionname', 'sts:sourceidentity', 'sts:transitivetagkeys', 'sts:durationseconds',
  'ec2:instancetype', 'ec2:region', 'ec2:imageid', 'ec2:owner', 'ec2:tenancy', 'ec2:metadatahttptokens', 'ec2:createaction',
  'ec2:instanceprofile', 'ec2:islaunchtemplateresource', 'ec2:launchtemplate', 'ec2:attribute',
  'lambda:layer', 'lambda:functionarn', 'lambda:vpcids', 'lambda:subnetids', 'lambda:securitygroupids',
  'lambda:functionurlauthtype', 'lambda:principal',
  's3:prefix', 's3:delimiter', 's3:max-keys', 's3:signatureversion', 's3:authtype', 's3:versionid',
  'secretsmanager:secretid', 'secretsmanager:versionstage', 'secretsmanager:versionid', 'secretsmanager:blockpublicpolicy',
  'ssm:sessiondocumentaccesscheck', 'ssm:documenttype',
  'cloudformation:templateurl', 'cloudformation:rolearn', 'cloudformation:resourcetypes',
  'glue:vpcids', 'glue:subnetids', 'glue:securitygroupids', 'ecs:task-cpu', 'ecs:task-memory', 'ecs:privileged',
]);

const CALLER_PREFIXES = ['aws:requesttag/', 's3:x-amz-', 's3:requestobjecttag', 'kms:encryptioncontext', 'kms:grant'];

export function keyControl(key: string): KeyControl {
  const k = key.toLowerCase();
  if (k === 'sts:externalid') return 'secret';
  if (CALLER_KEYS.has(k) || CALLER_PREFIXES.some((p) => k.startsWith(p))) return 'caller';
  return 'environment';
}

/**
 * The actions that carry an IAM-specific condition key, from the service reference (retrieved 2026-12-23).
 * On any other action the key is absent, so a condition on it never holds there.
 */
const KEY_ACTIONS: Record<string, RegExp> = {
  'iam:policyarn': /^iam:(attach|detach)(group|role|user)policy$/,
  'iam:permissionsboundary':
    /^iam:(create(role|user)|(attach|detach|put|delete)(role|user)policy|(put|delete)(role|user)permissionsboundary|(delete|get|update)role|updateroledescription|updateassumerolepolicy)$/,
  'iam:passedtoservice': /^iam:pass/,
  'iam:associatedresourcearn': /^iam:passrole$/,
  'iam:awsservicename': /^iam:createservicelinkedrole$/,
};

/** IAM calls that take tags. For other services the catalog does not say, so there any call might. */
const TAGGED = /^iam:(tag|create(instanceprofile|openidconnectprovider|policy|role|samlprovider|user|virtualmfadevice|workloadidentity\w+)$|uploadservercertificate$)/;

/** Both arguments in lower case. */
export function carriesKey(action: string, key: string): boolean {
  if (action.startsWith('iam:')) {
    if (key.startsWith('aws:requesttag/')) return TAGGED.test(action);
    if (key === 'aws:tagkeys') return TAGGED.test(action) || action.startsWith('iam:untag');
  }
  return KEY_ACTIONS[key]?.test(action) ?? true;
}

/**
 * The context of an unremarkable attacker: a request from an arbitrary internet host with
 * stolen long-term credentials. 198.51.100.0/24 is reserved for documentation (RFC 5737).
 */
export const BASELINE_IP = '198.51.100.23';

export function baselineValue(key: string, region: string): readonly string[] | null {
  switch (key) {
    case 'aws:sourceip':
      return [BASELINE_IP];
    case 'aws:requestedregion':
      return [region];
    default:
      return null;
  }
}

/** Keys that every request carries, so "absent" is not a candidate during witness search. */
export const ALWAYS_PRESENT = new Set(['aws:requestedregion']);
