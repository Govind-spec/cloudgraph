# Policy evaluation

Every finding depends on one question: *would AWS allow this request?* This page explains how CloudGraph answers it, and why the answer has three values.

## Three values and a witness

A snapshot does not contain requests. It does not say from which address a call comes or whether MFA was used. Tools that need a yes or no have to guess: treat unknown conditions as met and drown in false alarms, or treat them as failed and miss real paths.

CloudGraph evaluates conditions in Kleene logic with *true*, *false* and *unknown*. When the result is unknown it searches for a **witness**, a concrete set of context values for which every policy involved agrees to allow the request.

| Result | Meaning | Example |
| --- | --- | --- |
| Allowed | Holds for every request this identity can make. | An unconditional `Allow` |
| Conditional | Allowed exactly when the witness holds. The requirement is shown and lowers the score. | `aws:MultiFactorAuthPresent = true` |
| Denied | No context can make it work. | Two policies that demand different values of `aws:PrincipalTag/team` |

The last row matters. One policy may allow a request only from `10.0.0.0/8` while a boundary allows it only from `192.0.2.0/24`. Each looks satisfiable, and together they are not. Because the witness has to satisfy all layers at once, such contradictions are recognized.

When the question is about a resource that does not exist yet, such as "can this identity create *some* role?", CloudGraph tries one name for every combination of statements that could apply to it. Several calls can be asked to agree on one name.

Keys that AWS fills in from the identity are not unknown. `aws:PrincipalArn`, `aws:PrincipalOrgID`, `aws:username`, tags and similar keys are taken from the snapshot, and `aws:MultiFactorAuthPresent` is known to be absent for requests that are signed with a long-term access key, and for every role session, because `AssumeRole` does not pass it on. A key that an action does not carry, such as `iam:PolicyARN` on `iam:PutUserPolicy`, is absent as well.

## Layers

```mermaid
flowchart TD
  req([Request]) --> deny{Explicit deny in any policy?}
  deny -->|yes| no([Denied])
  deny -->|no| rcp{Resource control policies}
  rcp --> scp{Service control policies<br>allow at every level?}
  scp -->|no| no
  scp -->|yes| same{Same account?}
  same -->|yes| res{Resource policy names<br>this user or session?}
  res -->|yes| yes([Allowed])
  res -->|no| id{Identity policy, or a resource policy<br>that names the role or account}
  id -->|no| no
  id -->|yes| pb{Permissions boundary}
  pb -->|allows, or none| yes
  pb -->|no| no
  same -->|no| both{Identity policy with boundary<br>AND resource policy}
  both -->|both allow| yes
  both -->|otherwise| no
```

Some of the rules that are easy to get wrong, and are covered by tests:

- In the same account, a resource policy that names a *user* or a *role session* grants access by itself, and an implicit deny in the permissions boundary does not matter. One that names a *role* is still limited by the boundary.
- Role trust policies and KMS key policies are mandatory. An identity policy alone is never enough. A key policy that names the account hands the decision to IAM.
- Block Public Access closes a bucket to everybody outside the account, but only if S3 considers its policy public. A policy that names a foreign account stays in effect.
- Service control policies must allow a request at *every* level from the root to the account. They do not apply to the management account or to service-linked roles.
- A `Deny` with `NotPrincipal` hits every identity that has a permissions boundary, even one that it lists.
- `Deny` with `NotPrincipal`, `NotAction` and `NotResource`; negated condition operators, which are true when the key is missing; `ForAllValues`, which is true for an empty set.
- A policy variable without a value makes the statement not match. It does not become an empty string.
- In a resource ARN, `*` does not cross a colon unless it ends the segment pattern. A plain glob library gets this wrong in both directions.

## Patterns instead of examples

Policies are full of wildcards, and so are the questions. "Can this identity write *any* policy on *any* role below `/app/`?" is a question about sets. CloudGraph compares patterns as languages: `covers(a, b)` decides whether everything `b` matches is matched by `a`, and `intersect(a, b)` returns a pattern for what both match. Both are checked against a regular expression oracle with random patterns.

## What is approximated

See [Limitations](limitations.md).

## How it was checked

An independent simulator answers the same random requests. See [Testing](testing.md#differential-testing).
