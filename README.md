<h1 align="center">CloudGraph</h1>

<p align="center"><b>Finds what an AWS identity can turn its permissions into, proves it, and computes the smallest set of changes that stops it.</b></p>

<p align="center"><img src="docs/images/graph-path.png" alt="Attack path across three AWS accounts: four developers read a stored access key, act as ci-legacy, assume payments-deploy, and become administrator through payments-cfn-exec" width="920"></p>

Permissions in AWS rarely fail one at a time. A developer can read an old secret. The secret holds a key of a CI user. The CI user may assume a deployment role, and that role can pass an administrator role to CloudFormation. Four teams own one harmless piece each, and no policy review looks at all four together.

CloudGraph does. It evaluates IAM the way AWS does, follows what an attacker could *change* and not only what they can access, and explains every step down to the policy statement.

```bash
git clone https://github.com/Govind-spec/cloudgraph.git && cd cloudgraph
npm install
npm run dev        # the app, with a simulated company to explore
```

Everything runs locally: the analysis in a browser worker or in your terminal. There is no server, and the published page is not allowed to make network requests.

## What it does

| | |
| --- | --- |
| **Evaluates policies** | Identity, resource, trust and key policies, permissions boundaries, SCPs, RCPs, conditions and variables. The answer is yes, no, or *yes, if this holds*. |
| **Finds escalation paths** | 61 techniques, across accounts, starting from identities, workloads, third parties and strangers. They cover 84 of the 92 AWS paths in [pathfinding.cloud](https://pathfinding.cloud). |
| **Detects excess** | Unused privileges, dangerous combinations, public and over-shared resources, and boundaries that can be removed by those they bind. |
| **Explains risk** | Every score is a short product you can check by hand. |
| **Says what is *not* a problem** | Alarming permissions that another control holds back are listed with that control. |
| **Computes fixes** | The cheapest set of edits that cuts the paths and breaks nothing in recorded use, as policy diffs and AWS CLI commands. |
| **Compares before and after** | Try a change on a copy, or gate a pull request on new risk. |

## Three ideas that make it different

**Unknown is an answer.** A snapshot does not say whether a caller will use MFA. Most tools guess. CloudGraph evaluates conditions with three values and searches for a concrete request that satisfies all policies at once. If there is one, it tells you which. If there is none, the path is impossible and is not reported. [More](docs/policy-evaluation.md)

**Attackers change things.** The usual approach draws edges between identities as they are now. CloudGraph explores the *states* they can get into. Attaching `AdministratorAccess` to yourself is worthless under a permissions boundary, and CloudGraph notices, because it evaluates again after every step. It also finds paths where one identity prepares the ground for another. [More](docs/attack-engine.md)

**Fix causes, then check again.** Paths share steps, so a good cut stops several. The result is analyzed again, because closing one route can open the next. In the simulated company, 18 changes leave no critical or high finding and break nothing that is in recorded use. Two minor paths stay open, and the plan says why: every fix would stop deployments, so that is for the owner to decide. [More](docs/remediation.md)

<table>
<tr>
<td width="50%"><img src="docs/images/overview.png" alt="Overview with the number of exposed identities and the most urgent attack path"></td>
<td width="50%"><img src="docs/images/finding.png" alt="A finding with its attack path and the policy statements behind each step"></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/fix-plan.png" alt="Fix plan with a chart of total risk after each change"></td>
<td width="50%"><img src="docs/images/what-if.png" alt="Comparison before and after removing a permissions boundary"></td>
</tr>
</table>

## Command line

```bash
npm run cloudgraph -- analyze datasets/larkspur-pay.json --verbose
npm run cloudgraph -- explain datasets/larkspur-pay.json --as intern.noor --action iam:DeleteUserPermissionsBoundary --on intern.noor
npm run cloudgraph -- fix     datasets/larkspur-pay.json --out local/plan
npm run cloudgraph -- diff    before.json after.json --fail-on-new high --fail-on-breakage
```

`analyze --format sarif` writes results that GitHub code scanning can show. Exit codes make `analyze` and `diff` usable as gates in CI.

### Your own account

Only analyze accounts that you own or are authorized to assess.

```bash
npm run cloudgraph -- collect --out local/account.snapshot.json --usage
npm run cloudgraph -- analyze local/account.snapshot.json
```

`collect` uses the AWS CLI with your credentials and makes read-only calls. The output of `aws iam get-account-authorization-details` works as input as well. So far `collect` has been tested only against a stand-in for the AWS CLI. [Limitations](docs/limitations.md) lists this and everything else that is approximated.

## How do you know it is right?

- **Another implementation agrees.** Random policies are decided by CloudGraph and by an unrelated open-source simulator. This found two bugs that hand-written tests had missed. Every CI run uses a new seed.
- **Pairs, not examples.** 17 vulnerable environments each have a safe twin that differs in one control. Reporting the twin is a test failure.
- **Properties.** For example: no proposed change ever allows a request that was denied before.
- **Attempts to break it.** Two separate AI reviewers were asked to find wrong answers, and found many. Each is now a regression test.

[Testing](docs/testing.md) has the details.

## Performance

On an Apple M4, a full analysis takes 1.7 seconds for 1,000 identities and 14 seconds for 5,000, in a single thread. A fix plan takes 3 seconds for the simulated company, and 29 seconds for 300 identities with 74 changes. Details and method are in [benchmarks](docs/benchmarks.md).

## Documentation

| | |
| --- | --- |
| [Walkthrough](docs/walkthrough.md) | Ten minutes through the simulated company |
| [Architecture](docs/architecture.md) | Modules, data flow, decisions |
| [Policy evaluation](docs/policy-evaluation.md) | Three-valued logic and the layers of IAM |
| [Attack engine](docs/attack-engine.md) | States, fixpoint, refutations |
| [Risk scoring](docs/risk-scoring.md) | Factors and their values |
| [Remediation](docs/remediation.md) | Choosing cuts, least privilege from use |
| [Reference](docs/reference.md) | All rules, techniques and scenarios |
| [Comparison](docs/comparison.md) | PMapper, Cartography, Cloudsplaining |
| [Testing](docs/testing.md) · [Benchmarks](docs/benchmarks.md) · [Limitations](docs/limitations.md) | |

## Repository

```
packages/engine     the analysis engine, without dependencies
packages/cli        command line interface
apps/web            web interface (React, no server)
tools/crosscheck    comparison with an independent simulator
datasets, scenarios synthetic environments
```

## License

[MIT](LICENSE). The action catalog is built from the [AWS service reference](https://servicereference.us-east-1.amazonaws.com/). Technique identifiers refer to Datadog's [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud). CloudGraph is not affiliated with Amazon Web Services.
