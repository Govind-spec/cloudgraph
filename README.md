<h1 align="center">CloudGraph</h1>

<p align="center"><b>Finds what an AWS identity can turn its permissions into, proves it, and computes the smallest set of changes that stops it.</b></p>

<p align="center">
<a href="https://github.com/Govind-spec/cloudgraph/actions/workflows/ci.yml"><img src="https://github.com/Govind-spec/cloudgraph/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center"><img src="docs/images/graph-path.png" alt="Attack path across three AWS accounts: four developers read a stored access key, act as ci-legacy, assume payments-deploy, and become administrator through payments-cfn-exec" width="920"></p>

CloudGraph is a security analysis tool for AWS permissions. You give it a snapshot of who may do what in an AWS environment. It works out which identities could gain access that nobody meant to give them, shows each step with the policy statement that allows it, scores the risk, and proposes fixes that it has checked on a copy first.

It has a web app and a command line tool. Both run entirely on your computer, and both come with a simulated company, so you can try everything without an AWS account.

**Contents:**
[The problem](#the-problem) ·
[Quick start](#quick-start) ·
[The app](#the-app) ·
[What it finds](#what-it-finds) ·
[How it works](#how-it-works) ·
[One attack path, step by step](#one-attack-path-step-by-step) ·
[Risk scores](#risk-scores) ·
[Fixes](#fixes) ·
[The simulated company](#the-simulated-company) ·
[Command line](#command-line) ·
[Your own account](#your-own-account) ·
[Testing](#how-do-you-know-it-is-right) ·
[Performance](#performance) ·
[Comparison](#compared-with-other-tools) ·
[Limitations](#limitations) ·
[Code](#inside-the-repository) ·
[Documentation](#documentation)

## The problem

Permissions in AWS rarely fail one at a time. Take four facts, each owned by a different team:

- A developer can read an old secret.
- The secret holds an access key of a CI user.
- The CI user may assume a deployment role.
- The deployment role can hand an administrator role to CloudFormation.

Each one looks harmless in a review. Together, they make every developer an administrator of production.

The opposite happens as well. A policy can look alarming and be harmless, because a boundary, an organization policy or an encryption key stops it. A tool that reports those too buries the real problems in noise.

CloudGraph looks at everything together. It evaluates policies by the rules AWS documents, follows what an attacker could *change* and not only what they can access now, and reports a path only if every step of it holds up.

<details>
<summary><b>New to AWS permissions? The terms used here</b></summary>

| Term | Meaning |
| --- | --- |
| **IAM** | Identity and Access Management, the part of AWS that decides who may do what |
| **Identity** (or principal) | A user or a role that can make requests to AWS |
| **Role** | An identity without a password. Others *assume* it to get its permissions for a while |
| **Policy** | A JSON document that allows or denies actions on resources |
| **Trust policy** | The policy of a role that says who may assume it |
| **Permissions boundary** | An upper limit for one identity. Its other policies cannot grant more than this |
| **SCP, RCP** | Service and resource control policies: upper limits that an organization sets for whole accounts |
| **`iam:PassRole`** | The permission to hand a role to an AWS service, which then acts with it |
| **Privilege escalation** | Using the permissions one has to gain more than were intended |
| **Least privilege** | Granting what is needed and nothing else |

</details>

## Quick start

You need [Node.js](https://nodejs.org) 22.18 or newer. You do not need an AWS account.

```bash
git clone https://github.com/Govind-spec/cloudgraph.git && cd cloudgraph
npm install
npm run dev
```

Open the address that appears in the terminal, usually `http://localhost:5173`. The simulated company is already loaded. The [walkthrough](docs/walkthrough.md) shows its highlights in ten minutes.

## The app

| Page | What it is for |
| --- | --- |
| **Overview** | How many identities have an unintended path, and the most urgent one |
| **Findings** | Every finding with its path, evidence, score and possible fixes. **Contained** lists what looks bad and is not |
| **Graph** | Identities, roles, workloads and data as an interactive map, with the attack paths on it |
| **Fix plan** | The set of changes that removes the most risk for the least effort. Untick one and see what comes back |
| **What if** | Edit a policy, remove a boundary or delete an identity on a copy, and compare before and after |
| **Ask** | "Can this identity do this to that resource?", answered layer by layer |
| **Environments** | Open a snapshot of your own, the simulated company, or one of the small scenarios |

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

## What it finds

There are 20 rules in six groups. The [reference](docs/reference.md#rules) lists them all.

| Group | Examples |
| --- | --- |
| **Escalation** | An identity can become administrator, or can reach sensitive data through another identity. A chain of roles leads from development to production |
| **Exposure** | A bucket is public. A role trusts an unknown account, a vendor without an external ID, or any GitHub repository with a similar name |
| **Excessive privilege** | Unexpected administrators, unused privileged access, the right to pass any role to any service or to read every secret |
| **Dangerous combinations** | One identity can delete data *and* its backups, switch off logging and threat detection, or copy a database out through a shared snapshot |
| **Weak guardrails** | An identity can remove its own permissions boundary |
| **Hygiene** | Console access without MFA, old access keys, privileged identities that nobody uses |

Behind the escalation rules are **61 techniques**, such as attaching a policy to oneself, passing a role to a new Lambda function, or rewriting a trust policy. They cover 84 of the 92 AWS paths in [pathfinding.cloud](https://pathfinding.cloud), a public catalog of them.

## How it works

```mermaid
flowchart LR
  snap[(Snapshot of<br>an environment)] --> eval[Evaluate policies<br>yes, no, or yes if ...]
  eval --> attack[Explore what each<br>identity can turn into]
  attack -->|the state has changed,<br>so ask again| eval
  attack --> find[Score and explain<br>findings]
  find --> fix[Choose the cheapest<br>set of fixes]
  fix -->|apply to a copy,<br>analyze again| eval
  find --> out[Web app, terminal,<br>SARIF, Markdown]
  fix --> out
```

Three ideas set it apart:

**1. Unknown is an answer.** A snapshot does not say whether a caller will use MFA or which network they come from. Many tools have to guess. CloudGraph evaluates conditions as *true*, *false* or *unknown*, and then searches for one concrete request that satisfies all policies at once. If there is one, the finding tells you what it needs. If there is none, the path is impossible and is not reported. [Policy evaluation](docs/policy-evaluation.md)

**2. Attackers change things.** The usual approach draws a line between two identities if one can become the other today. CloudGraph explores the *states* an identity can get into, and evaluates every policy again after each step. Attaching `AdministratorAccess` to yourself is worthless under a permissions boundary, and CloudGraph notices. It also finds paths where one identity prepares the ground for another. [Attack engine](docs/attack-engine.md)

**3. Fix causes, then check again.** Paths share steps, so one good cut can stop several. Every proposed set of changes is applied to a copy, and the copy is analyzed again, because closing one route can open the next. [Remediation](docs/remediation.md)

## One attack path, step by step

This is a real finding in the simulated company. `ben.ito` is a developer without any access to production.

| Step | What happens | What allows it |
| --- | --- | --- |
| 1 | Ben reads the secret `legacy/ci-aws-keys` in the development account. It holds an access key of `ci-legacy` | `secretsmanager:GetSecretValue`, granted by the policy `developer-access` |
| 2 | As `ci-legacy`, Ben assumes the role `payments-deploy` in production | `sts:AssumeRole`, granted by the user's policy and the trust policy of the role |
| 3 | `payments-deploy` creates a CloudFormation stack and passes it the role `payments-cfn-exec`, which is an administrator | `iam:PassRole` and `cloudformation:CreateStack`, granted by the policy `deploy` |
| Result | Ben controls the production account | Three other developers can do the same |

CloudGraph gives it a score of 80, critical. The fix is not to rebuild the pipeline. The plan reduces `payments-cfn-exec` to the 14 actions it uses, and that also stops the other paths that end at this role.

## Risk scores

A score is only useful if you can argue with it. So it is a short product, and every factor is shown with its reason:

```
score = impact × exposure × ease of each step × ease of each requirement × breadth
```

For the most urgent path, which starts at any GitHub account: `100 × 1 × 0.95 × 1 × 0.9 × 1.08 = 92`. Critical starts at 70, high at 50, medium at 30 and low at 10. The factors are judgments and not probabilities. [Risk scoring](docs/risk-scoring.md) explains each one.

## Fixes

The plan is a list of changes with policy diffs and AWS CLI commands. Where a change replaces a policy, the old version is saved next to it, so you can go back.

- **It respects what is in use.** A change that would deny something in recorded activity is never chosen automatically.
- **It knows what AWS does not record.** AWS never tracks the use of `iam:PassRole`, for example. That is treated as "unknown", not as "unused".
- **It never opens anything.** No proposed change may allow a request that was denied before. Tests check this for every scenario and for random policies.
- **It admits what it cannot solve.** If every fix would break something, the path is listed under *Left for a decision*, with the reason.
- **It applies nothing.** You review the commands and run them yourself.

## The simulated company

**Larkspur Pay** is a fictional payment company with 6 AWS accounts, 69 identities, 43 resources and 110 policies. It has organization policies, single sign-on, encryption keys and a deployment pipeline. Its weaknesses are of the kind that survive reviews, because each change made sense on its own.

| | Before | After the fix plan |
| --- | ---: | ---: |
| Critical and high findings | 13 | **0** |
| Medium and low findings | 14 | 11 |
| Identities with an unintended path | 16 | 3 |
| Total risk | 1,511 | 370 |

The plan has 18 changes, and nothing in the recorded activity would stop working. The 3 identities that are left can reach one bucket of receipts through two low-risk paths. Closing them would stop deployments, so the plan leaves that to the owner.

There are also **17 pairs of small scenarios**. In each pair, one environment is vulnerable, and its twin is safe because of a single control. They are the quickest way to learn a technique, and the tests use them, too.

## Command line

```bash
npm run cloudgraph -- help
```

| Command | What it does |
| --- | --- |
| `analyze <snapshot>` | Reports findings as text, JSON, Markdown or SARIF |
| `explain <snapshot> --as … --action … --on …` | Answers "can they do this, and why?" |
| `fix <snapshot> --out <folder>` | Writes the fix plan with policies and commands |
| `diff <before> <after>` | Compares two snapshots |
| `collect --out <file>` | Takes a snapshot of your own account |
| `demo --out <file>` | Writes the simulated company, or a generated one of any size |

For example, `receipt-webhook` has a policy that allows it to read merchant statements. Can it?

```bash
npm run cloudgraph -- explain datasets/larkspur-pay.json --as receipt-webhook --action s3:GetObject --on "arn:aws:s3:::larkspur-merchant-statements/*"
```

It cannot, and the answer says why (shortened):

```
DENIED  s3:GetObject on arn:aws:s3:::larkspur-merchant-statements/cloudgraph-probe

✓ Explicit deny              No Deny statement matches in any policy.
✓ Service control policies   Allowed at every level: Root → Production → payments-prod.
✓ Identity policies          At least one statement allows the action.

The data is encrypted, so AWS also checks kms:Decrypt on arn:aws:kms:us-east-1:444444444444:key/…

✗ Resource-based policy      Must allow this caller, and does not.
✗ Identity policies          No statement allows the action on this resource.
```

### As a check in CI

`analyze` and `diff` can fail a build. The exit code is 0 if all is well, 1 if a condition was met, and 2 for an error.

```bash
npm run cloudgraph -- analyze account.snapshot.json --fail-on critical
npm run cloudgraph -- diff before.snapshot.json after.snapshot.json --fail-on-new high --fail-on-breakage
```

SARIF output can be shown by GitHub code scanning. `--silent` keeps npm's own lines out of the file:

```bash
npm run --silent cloudgraph -- analyze account.snapshot.json --format sarif > results.sarif
```

## Your own account

> [!IMPORTANT]
> Only analyze accounts that you own or are authorized to assess. A snapshot shows how to attack an account, so treat the file as confidential.

You need the [AWS CLI](https://aws.amazon.com/cli/), signed in.

```bash
npm run cloudgraph -- collect --out local/account.snapshot.json --usage
npm run cloudgraph -- analyze local/account.snapshot.json
```

You can also open the file in the app under **Environments**. The output of `aws iam get-account-authorization-details` works as input, too, but contains less.

- **Read-only.** `collect` lists identities, policies and the settings of resources. It never asks for the value of a secret, the content of a bucket or the rows of a table. Of Lambda functions, it saves only the name, the role and whether they are public, and not their environment variables.
- **Scope.** Identities are read in full, and resources only in the region of your AWS CLI profile. For several accounts, repeat `--profile <name>`.
- **Private.** There is no server. The production build of the app has a security policy that forbids network requests, so it cannot send your snapshot anywhere. Git ignores `local/` and `*.snapshot.json`.
- **Not tried on a live account yet.** So far `collect` has been tested only against a stand-in for the AWS CLI. Treat the first run as a trial and read its warnings.

Some things only you know. Adding them to the snapshot makes the result more precise:

| In the snapshot | What it says |
| --- | --- |
| `accounts[].environment` | `production`, `staging`, `development`, `security`, `shared` or `management` |
| `intent.authorizedAdmins` | ARNs of the identities that are meant to be administrators |
| `intent.trustedAccounts` | IDs of known third-party accounts |
| `intent.publicResources` | ARNs of resources that are public on purpose |
| `accounts[].resources[].sensitivity` | `public`, `internal`, `confidential` or `restricted` |
| `accounts[].resources[].credentialsFor` | ARNs of the identities whose keys are stored in this resource |

## How do you know it is right?

A wrong answer from a security tool is worse than none. Over 380 automated tests look for different kinds of mistakes:

- **Another implementation agrees.** CloudGraph and an unrelated open-source simulator decide the same random requests. This found two bugs that hand-written tests had missed. Every CI run compares 6,000 new cases.
- **Pairs, not examples.** Each vulnerable scenario has a safe twin. Reporting the twin is a test failure.
- **Properties.** Some claims are checked with random input. For example: a least-privilege policy never allows anything the old one did not.
- **Attempts to break it.** Two separate AI reviewers were asked to find wrong answers, and found many. The mistakes became regression tests, and a few narrow cases are listed as limitations.

```bash
npm test
```

[Testing](docs/testing.md) has the details, including the most instructive mistakes.

## Performance

Measured on an Apple M4, in a single thread:

| Identities | Full analysis |
| ---: | ---: |
| 100 | 0.15 s |
| 1,000 | 1.7 s |
| 5,000 | 14 s |

A fix plan takes longer, because everything is analyzed again after each change: 3 seconds for the simulated company, and 29 seconds for 300 identities with 74 changes. For thousands of identities, expect minutes or more. [Benchmarks](docs/benchmarks.md) describes the method.

## Compared with other tools

CloudGraph learned from three open-source projects:

| | Good at | What CloudGraph does differently |
| --- | --- | --- |
| [PMapper](https://github.com/nccgroup/PMapper) | Who can become whom in AWS, as a graph | Evaluates again after every change an attacker makes, so boundaries still count |
| [Cartography](https://github.com/cartography-cncf/cartography) | An inventory of assets across many platforms | Solves conditions instead of only recording that there is one |
| [Cloudsplaining](https://github.com/salesforce/cloudsplaining) | Readable reports about risky policies | Looks at all policies together, and shows which control makes an alarming one harmless |

None of the single ideas is unheard of. Combined in an open tool that runs in a browser tab, they are the contribution of this project. The [comparison](docs/comparison.md) goes deeper and says when another tool is the better choice.

## Limitations

- It covers AWS IAM only. Software vulnerabilities, network paths and other clouds are out of scope.
- Session policies, KMS grants, the root user, S3 ACLs and access points are not modelled. Eight paths from pathfinding.cloud are missing.
- It cannot know that a secret holds an access key unless you say so.
- None of the generated commands has been run against AWS. Review them first.

[Limitations](docs/limitations.md) has the full list, and marks what could hide a real path.

## Inside the repository

```
packages/engine     the analysis engine, without any dependencies
  src/model           reads and validates snapshots
  src/policy          decides single requests
  src/catalog         24,039 AWS actions with their resources and conditions
  src/attack          explores what identities can turn into
  src/findings        rules, scores, explanations, contained look-alikes
  src/remediation     chooses and checks fixes
  src/diff            compares two environments
  src/simulate        the simulated company and the scenarios
packages/cli        command line tool
apps/web            web app, with the engine in a background worker
tools/crosscheck    comparison with an independent simulator
datasets, scenarios synthetic environments as JSON
docs                documentation and benchmarks
```

It is written in TypeScript, and the web app uses React and Vite. The graph layout is part of the project. Tests use Vitest and fast-check. The engine has no dependencies on purpose: a tool that reads a map of your weaknesses should be easy to audit. [Architecture](docs/architecture.md) explains this and other decisions.

| Command | What it does |
| --- | --- |
| `npm run dev` | Starts the app with hot reload |
| `npm test` | Runs all tests |
| `npm run build` | Checks types and builds the CLI and the app |
| `npm run bench` | Runs the benchmarks |

To contribute a rule or a technique, read [Contributing](CONTRIBUTING.md) first.

## Documentation

| | |
| --- | --- |
| [Walkthrough](docs/walkthrough.md) | Ten minutes through the simulated company |
| [Architecture](docs/architecture.md) | Modules, data flow, decisions |
| [Policy evaluation](docs/policy-evaluation.md) | Three-valued logic and the layers of IAM |
| [Attack engine](docs/attack-engine.md) | States, and why edges are not enough |
| [Risk scoring](docs/risk-scoring.md) | Every factor and its value |
| [Remediation](docs/remediation.md) | How fixes are chosen and checked |
| [Reference](docs/reference.md) | All rules, techniques and scenarios |
| [Comparison](docs/comparison.md) | PMapper, Cartography and Cloudsplaining in detail |
| [Testing](docs/testing.md) | How it is tested, and what that found |
| [Benchmarks](docs/benchmarks.md) | Method and results |
| [Limitations](docs/limitations.md) | What is approximated or missing |

## Security and license

Please report vulnerabilities, including wrong answers, as described in the [security policy](SECURITY.md). Never attach a snapshot of a real account to an issue.

CloudGraph is available under the [MIT license](LICENSE). The action catalog is built from the [AWS service reference](https://servicereference.us-east-1.amazonaws.com/). Technique identifiers refer to Datadog's [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud). CloudGraph is not affiliated with Amazon Web Services.
