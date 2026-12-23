# Testing

A wrong answer from a security tool is worse than none, because somebody will rely on it. The tests are layered so that each kind of mistake has something that is good at finding it.

| Layer | What it checks | Where |
| --- | --- | --- |
| Conformance | Single rules of IAM, with the documented examples | `packages/engine/test/evaluation.test.ts` |
| Properties | Claims about all inputs, with random ones | `pattern.test.ts`, `remediation.test.ts`, `ingest.test.ts` |
| Differential | The same decision from an unrelated implementation | `tools/crosscheck` |
| Scenarios | 17 pairs of environments that differ in one control | `scenarios.test.ts` |
| Safety | No change ever opens anything, over every scenario, generated organizations and random policies; commands fit the limits of IAM | `safety.test.ts`, `remediation.test.ts` |
| Comparison | Nothing that got worse is called safer, and neither is a snapshot with gaps | `comparison.test.ts` |
| Composition | Paths that take several permissions together, and look-alikes that are contained | `attack.test.ts`, `composition.test.ts` |
| Consistency | Two parts of CloudGraph agree with each other | `question.test.ts`, `graph.test.ts`, `larkspur.test.ts` |
| End to end | The CLI as a user runs it: output, exit codes, hostile names | `packages/cli/test` |

```bash
npm test
npm run test:coverage
npm ci --prefix tools/crosscheck && npm run crosscheck -- 6000 1
```

## Differential testing

Tests that I write share my misunderstandings. So random policies and requests are also given to [`@cloud-copilot/iam-simulate`](https://github.com/cloud-copilot/iam-simulate), a separate implementation of the same AWS documentation. Identity policies, boundaries, service control policies, resource, trust and key policies, conditions and variables are generated in combination. Three claims are tested:

- **Strict.** With a complete request context, both give the same answer.
- **Witness.** When CloudGraph says "allowed if …", the other simulator allows exactly that request.
- **Refuted.** When CloudGraph says that no context can work, sampled contexts do not work either.

This found two real mistakes, which were in none of the hand-written tests:

1. A statement with `NotResource` and a policy variable that has no value was treated as matching. AWS ignores the statement.
2. The witness search missed values that have to satisfy two constraints on one key at the same time. It reported "impossible" where a request existed.

Both now have a regression test. To check that the method works at all, four bugs were planted in copies of the evaluator, and all four were found.

The simulator has a copyleft license. It lives in a package of its own, and nothing from it is imported or shipped by CloudGraph. The comparison covers single decisions. It does not cover resource control policies or attack paths.

One difference is intended. The simulator accepts MFA information in a role session if it is told so. AWS never puts it there, so the comparison does not either.

## Adversarial review

The tests above check what somebody thought of. So two separate AI reviewers were asked to break the result: one to make the engine say "safe" about something that is not, the other to make a fix plan break something, widen access or produce a wrong command. They wrote small environments with a known answer and compared.

They found a good deal. The most instructive cases for the engine:

- A single service control policy against attaching `AdministratorAccess` made every administrator disappear from the result. The test for "administrator" asked for that one call.
- "May create roles" and "may attach policies to `app-*`" were checked with different invented names, so the combination was not seen.
- A `Deny` in an inline policy counted as a guardrail, although its subject could overwrite the policy.
- Read access to an encrypted bucket was called harmless for an identity that may rewrite the key policy.
- A role session was assumed to be able to carry MFA. It cannot, which made a few findings false alarms.

And for the fix plan and the comparison:

- Removing an untrusted account from a trust policy also dropped a `Deny` that required MFA. The "fix" opened the role to others.
- A policy that was attached to one identity and served as the boundary of another was emptied for the first, which took the limit away from the second.
- A least-privilege policy could be longer than IAM accepts, so AWS would have refused it.
- A second snapshot in which an account could not be read looked like a big improvement.

Each one is now a test, next to a variant in which the control does hold. What was left out on purpose is listed under [Limitations](limitations.md).

## Properties

- `covers(a, b)` holds if and only if no short word is matched by `b` and not by `a`.
- `intersect(a, b)` is empty exactly when the patterns are disjoint, and otherwise returns something both match.
- Wildcard matching agrees with a regular expression oracle.
- A policy that was right-sized **never allows anything the old one did not**, for random policies and random usage. This one failed at first: with `NotResource: photos/a*`, observed use of `photos/*` was copied into the new policy.
- The solver for small hitting sets returns the same cost as exhaustive search.

## Scenarios

Each pair consists of a vulnerable environment and one that looks almost the same and is safe. A tool that reports both is as useless as one that reports neither. The test requires the expected finding, with the expected path, in the first, and silence in the second. Where a control does the work, the refutation has to name it. The pairs are listed in the [reference](reference.md#scenarios).

## The simulated organization

The complete list of expected findings and of contained look-alikes is part of the test, so a change that adds noise fails just like one that misses something. Further checks: scores can be recomputed from their explanation, results are deterministic, nothing is both reported and refuted, the plan closes every path without breaking recorded activity, and the order of the plan never increases risk.

## Performance

`npm run bench` generates organizations with a seeded generator and writes [benchmarks.md](benchmarks.md).
