# Risk scoring

A score is only useful if you can argue with it. CloudGraph's is a product of a few factors, each of which is shown with its value and reason, so anyone can recompute it by hand.

```
score = impact × exposure × ease of each step × ease of each requirement × breadth
```

The result is between 0 and 100. Critical starts at 70, high at 50, medium at 30, low at 10.

## Example

The most urgent path of the simulated organization:

| Factor | Value | Why |
| --- | ---: | --- |
| Impact | 100 | Administrator of a production account |
| Exposure | × 1 | Starts from any account at the identity provider |
| Step 1 | × 0.95 | Assume role with a web identity token |
| Step 2 | × 1 | Assume role |
| Step 3 | × 0.9 | Create a stack with a role |
| Breadth | × 1.08 | Three identities of the organization can start here as well |
| **Score** | **92** | |

## Factors

**Impact** is what the attacker gets. Administrator access counts 100 points in management and production accounts, 95 in security, 90 in shared services, 85 when the environment is unknown, 75 in staging and 60 in development. Data counts 90 when restricted, 70 when confidential, 40 when internal, 5 when public. An administrator can read everything in the account, so administrator access never counts less than the most sensitive data there.

**Exposure** is how likely it is that an attacker already is at the starting point.

| Starting point | Factor |
| --- | ---: |
| No credentials needed, any AWS account, any account at an identity provider | 1.00 |
| User who signs in without MFA | 0.90 |
| Workload that faces the internet | 0.85 |
| User with a long-term access key, or with unknown credentials | 0.80 |
| Known third party | 0.75 |
| User who signs in with MFA | 0.65 |
| Internal workload, or a role that has to be assumed first | 0.60 |

**Ease** is how reliably a technique works once the permissions are there: 0.97 for a single IAM call, 0.75 for replacing the startup script of an instance, which needs a restart. The values are in the [reference](reference.md#escalation-techniques).

**Requirements** are conditions the attacker cannot choose, such as MFA or a source network. Each counts once per path. A condition the caller controls, such as a session name, costs nothing.

**Breadth** is `1 + 0.05 × log2(identities)`, at most 1.2. A weakness that twenty people can use is somewhat worse than one that a single person can use. It is not twenty times worse.

## Total risk

To compare two environments, the score of the worst finding is taken for every identity and resource, and these are added up. Adding all findings would be misleading. Removing a permission can split one severe finding into three milder ones, and that is not an increase in risk.

Even so, the total can rise after an improvement. When direct access to data is removed, a longer path that was hidden behind it can become a finding of its own. The comparison lists such findings, so the reason is visible.

## What the score is not

The factors are judgments, not measurements. They were chosen so that the order of the findings matches what an experienced reviewer would work on first, and they are the same for everybody. They are not probabilities, and a 90 is not "twice as likely" as a 45. To change them for your organization, edit [`risk.ts`](../packages/engine/src/findings/risk.ts).
