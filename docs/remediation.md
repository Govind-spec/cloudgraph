# Remediation

## Cut paths, not findings

A list with one recommendation per finding makes people fix the same thing five times. Attack paths share steps. If four developers can read a secret that holds a key that can pass a role to CloudFormation, there are many places to cut, and one of them stops everybody.

```mermaid
flowchart LR
  A[Trace every path] --> B[Propose edits that<br>break one of its steps]
  B --> C[Which edits would<br>break something in use?]
  C --> D[Cheapest set of harmless edits<br>that hits every path it can]
  D --> E[Apply to a copy,<br>analyze it again]
  E -->|a new path has appeared| B
  E -->|nothing new| F[Order by risk removed<br>per effort]
```

This is a weighted hitting set problem. Whether an edit cuts a path is not guessed from its description. The path is replayed against the changed policies, step by step. Small instances are solved exactly by branch and bound, larger ones greedily.

The loop is needed because closing one route can make another one the easiest. For the simulated organization it takes four rounds.

## Least privilege from use

Where there is last-accessed data, CloudGraph writes a policy that covers what was used and nothing that was not granted before. Two rules keep it honest:

- **It never grants more than today.** Every statement is intersected with what the identity already has. A property test found a mistake here: the first version compared example ARNs and let `photos/*` through although `photos/a*` was excluded.
- **"No record" is not "unused".** AWS does not track data events such as `s3:GetObject` at action level in last-accessed reports, and it never tracks `iam:PassRole`. Such actions are carried as *uncertain* and stay in the policy, also when a wildcard is spelled out. Without usage data, nothing is right-sized.

If the exact list of actions would be larger than IAM accepts, the policy names shorter patterns such as `ec2:Describe*` instead, as long as the current policy allows all of the pattern. If that is not enough, the change is not offered.

## What a change never does

- **It never opens anything.** Only `Allow` statements are edited or removed. A `Deny` stays, and so does a policy that serves as somebody's permissions boundary: if nothing would be left of it, it is detached where it is attached, and the boundary keeps working. A property test compares decisions before and after every proposed change, for identities and outsiders, over the demo, the scenarios, generated organizations and random policies.
- **It never takes permissions from an approved administrator on its own.** The path to that person is cut elsewhere. If only a policy that they share could be changed, that is left for a decision.
- **It never leaves an old version behind.** Someone with `iam:SetDefaultPolicyVersion` could switch back to it. The commands delete the other versions first, which also makes room under the limit of five, and `rollback.json` keeps the old document.
- **It never edits what is maintained elsewhere.** AWS managed policies are left alone. For the roles of IAM Identity Center (`AWSReservedSSO_*`) the plan describes the change to the permission set, because AWS would refuse a change to the role.

An external ID has to be agreed on with the vendor. The command for it stops until `EXTERNAL_ID` is set.

## What a plan promises

- Changes that would deny something in recorded use are never chosen automatically, neither alone nor together with the other changes. If only such a change could cut a path, the path is listed under "left for a decision" together with the reason.
- A change that removes something that is only *possibly* in use is marked, and lists what that is.
- The numbers after each change come from a full analysis of the changed environment.
- Policies are replaced before they are removed, so nobody is locked out halfway. The one exception is an identity whose old and new inline policies together exceed the size limit of IAM. There the old one has to go first.
- If the snapshot is incomplete, the plan says so.
- Nothing is applied. The output is a set of commands and policy documents to review.

## Before and after

`cloudgraph diff` and the "What if" page compare two environments: findings that are fixed, new, or rerouted (same goal, another way); who gained or lost reach to accounts and data; granted actions per identity; and recorded activity that would now be denied.

Any rise in risk makes the verdict "riskier" or "mixed", including a goal that was in reach before and is now easier to get to. New access has a level too:

| New access or reach | Level |
| --- | --- |
| Administrator of an account | critical |
| Restricted data | high |
| Confidential data | medium |
| Internal data | low, and only if an attack is needed |

If the second snapshot lacks something that the first one has, such as an account, a policy document or usage data, a drop in risk may only mean that less was read. The verdict is then "unclear" unless something got worse, and the comparison lists what is missing.

In a pull request, `--fail-on-new high --fail-on-breakage` turns this into a gate. The first option fails for anything new at this level or above, and for an incomplete second snapshot. The second one fails when something in recorded or possible use would be denied.
