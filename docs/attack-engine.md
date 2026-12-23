# Attack engine

## Edges are not enough

Most tools that look for privilege escalation build a graph of identities, draw an edge from A to B when A can become B, and search it for paths to an administrator. That misses two things, because the edges are computed once, before anyone has changed anything.

**Changes compose.** Ana may attach a policy to the role `reports`, but cannot assume it. Ben may assume `reports`, which can do nothing interesting. No single edge leads anywhere. An attacker who controls both is an administrator: Ana makes `reports` powerful, and Ben uses it.

**Changes are limited.** Noor may attach any policy to herself, so she looks one call away from administrator. But she has a permissions boundary, and it does not allow `iam:*`. She can attach `AdministratorAccess` all day long and it changes nothing. Reporting her as an administrator wastes everybody's time.

## States and a fixpoint

CloudGraph does not search a graph of identities. It searches the *states* they can get into.

```mermaid
stateDiagram-v2
  direction LR
  state "noor, as she is" as a
  state "noor + AdministratorAccess" as b
  state "noor + AdministratorAccess, no boundary" as c
  [*] --> a
  a --> b: iam#58;AttachUserPolicy
  b --> b: administrator? No, the boundary caps it
  b --> c: iam#58;DeleteUserPermissionsBoundary, if allowed
  c --> [*]: administrator
```

A state is an identity together with the policies, group memberships and boundary it has after the attacker's changes. What an attacker has is a set of facts: identities under control, in which state, and changes made to others. Each technique derives new facts from existing ones. After every step the **whole policy evaluation runs again** on the new state. The boundary, the service control policies and the key policy get another chance to say no.

A change has a scope: one identity, or whoever is in a group, has a managed policy, or is capped by a boundary at that moment. "Join the group" and "rewrite the group's policy" add up in either order because of this. Creating an identity, registering an MFA device, setting a tag that some policy trusts, and deleting an explicit `Deny` are ordinary changes too. Alone they often lead nowhere, and then they are not reported.

Combining all changes in all ways would explode. Changes that only add permissions are therefore collected in one chain per identity, since having more of them never hurts, and each change is also tried by itself.

Facts are only added, never taken away, so the process ends. They are explored cheapest first, which is Knuth's generalization of Dijkstra's algorithm to rules with several premises. For every fact this yields its easiest derivation. That derivation is the attack path, and every step in it carries the policy decisions, with the exact statements, that make it possible.

## What counts as unintended

Assuming a role that names you in its trust policy is not an attack. Somebody granted it. The engine marks such steps as *sanctioned* and starts a finding at the first step that is not. In the interface, a hollow line is access that was granted on purpose, and a solid line is access that was not. One exception is reported on its own: a chain of sanctioned hops that leads from a less protected environment into a more protected one ([ESC-03](reference.md#rules)). Nobody approved the whole chain.

## Starting points

Identities are not the only ones who start an attack. The engine also explores:

- anyone on the internet without credentials,
- any AWS account, and every account or foreign identity that some policy mentions. An outsider chooses the name, the tags and the MFA state of the identity it calls with, so a condition on `aws:PrincipalArn` that matches any account keeps nobody out,
- anyone who can get a token from an identity provider that a role trusts. For GitHub Actions, it constructs the token an unrelated repository would get and tests it against the trust policy. This is how `repo:larkspurpay*` turns out to match a stranger's `larkspurpay-x/anything`.

## Goals

Administrator access in an account, and reading data that is marked restricted or confidential. Reading includes `kms:Decrypt` on the key that encrypts the data. Without it, `s3:GetObject` returns an error, and CloudGraph says so instead of raising an alarm.

An administrator is an identity that controls IAM and can touch arbitrary data and compute in the account. This is checked by evaluation and not by looking for a policy called `AdministratorAccess`. There are several ways to control IAM, and a guardrail that forbids one of them leaves the others. What a service control policy withholds from the whole account does not count against an administrator: whoever controls an account without Lambda still controls it. The finding lists what is withheld.

## Refutations

A security team wants to know why something is *not* a finding, too. When a step looks right but is stopped, the engine records which control stopped it. The reports list these as **contained**, with the statement that holds. There are two reasons to show them. They answer the question "why does the other scanner flag this and you do not?", and they show which controls carry weight, so nobody removes them by accident.

## Adding a technique

1. Add an entry to `TECHNIQUES` in [`techniques.ts`](../packages/engine/src/attack/techniques.ts).
2. For a role that is passed to a service, add a row to `PASS_ROLE_RULES`. The calls in a row have to be allowed for one and the same new resource, and `@` stands for it. For a takeover of an existing workload, add one to `HIJACK_RULES`. Anything else needs a few lines in `engine.ts`.
3. Add a fix in `remediation/fixes.ts` if the generic ones do not cut it.
4. Add a vulnerable and a safe version to `simulate/scenarios.ts`. The tests pick them up.

The current list is in the [reference](reference.md#escalation-techniques).
