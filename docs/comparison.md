# Comparison with existing tools

Three open-source projects shaped this one. The notes below come from reading their source code and documentation on December 23, 2026. They describe differences in approach. No tool was benchmarked against another, and the projects may have changed since.

| | [PMapper](https://github.com/nccgroup/PMapper) | [Cartography](https://github.com/cartography-cncf/cartography) | [Cloudsplaining](https://github.com/salesforce/cloudsplaining) | CloudGraph |
| --- | --- | --- | --- | --- |
| Question it answers | Who can become whom in AWS? | What do we have, and how is it connected, across many platforms? | Which policies violate least privilege? | What can each identity turn its permissions into, and what is the cheapest way to stop it? |
| Method | Graph with fixed edges, local policy simulation | Neo4j graph of assets, permission relationships from a list | Scan of each policy by itself | Fixpoint over changing identity states, three-valued evaluation |
| Conditions | Evaluated with the context that is given. A missing key counts as not met, with a second try for MFA. | Recorded on the relationship, not evaluated | Not the subject | Solved: the result includes the context that is needed |
| Boundaries and SCPs | Part of the simulation | Not found in the permission relationship code | Not the subject | Evaluated at every step, also after a change |
| Explains why something is *not* a problem | – | – | Exclusions are written by hand | Yes, with the statement that holds |
| Fixes | – | – | Guidance per finding | Computed set of changes, checked by a new analysis |
| License | AGPL-3.0 | Apache-2.0 | BSD-3-Clause | MIT |
| Activity | Last release January 2022 | Active CNCF project | Active | New |

## What each one taught

**PMapper** established the idea that privilege escalation is a graph problem. Its administrator check asks whether an identity can attach a policy to itself, and if so marks it as an administrator. It does not evaluate again whether a permissions boundary would cap the result. Its edges connect pairs of identities as they are now, so a path that needs one identity to change another one before a third uses it is not represented. This led to the two central ideas here: explore *states* instead of identities, and evaluate again after every change.

**Cartography** shows how valuable it is to put everything into one graph, far beyond IAM and AWS. For permissions, it draws relationships from a configurable list and marks those that have a condition. According to its documentation, a conditional `Deny` currently counts as an absolute one. For an inventory that is a sensible simplification. For a verdict, it hides paths. This led to evaluating conditions with a third value instead of dropping them.

**Cloudsplaining** makes findings readable for people who do not live in IAM, and its report made clear how much presentation matters. It looks at policies one at a time. Whether a risky statement has any effect depends on the boundary, the SCPs and the trust policies around it. This led to refutations: showing the alarming statement *and* the control that makes it harmless.

## What is original here

1. **Conditions are solved, not guessed.** Three-valued evaluation with a search for one request context that satisfies all policy types at once, and a proof when there is none.
2. **A fixpoint over identity states.** Paths that need changes to several identities are found. Changes that a guardrail makes worthless are not reported.
3. **Refutations.** Near misses are listed with the control that stops them.
4. **Choke-point remediation.** The cheapest set of edits that hits every path, verified by running the analysis on the result.
5. **Break-aware least privilege.** Changes are checked against recorded activity, and "AWS does not track this" is kept apart from "not used".
6. **Encryption counts.** Read access without the key is not treated as access.

None of these ideas is unheard of in research or commercial products, and `iam-simulate`, which is used here for testing, has its own mode to discover conditions. Combined in an open tool that runs in a browser tab, they are the contribution of this project.

## When to use something else

- To inventory a company across clouds and SaaS products: Cartography.
- To review policies quickly in a pull request, without context: Cloudsplaining, or IAM Access Analyzer's policy checks.
- To learn about techniques and practice them in a lab: [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud), which CloudGraph's technique list links to.
- For continuous monitoring with authoritative answers from AWS itself: IAM Access Analyzer.
