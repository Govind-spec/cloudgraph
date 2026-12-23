# Architecture

CloudGraph is one engine with two front ends. The engine is plain TypeScript without dependencies, DOM or Node APIs, so the same code runs in the command line tool and in a browser worker. There is no server. A snapshot of a real account is a map for attackers, so the safest place for it is the machine it was taken on.

```mermaid
flowchart LR
  subgraph sources [Input]
    aws[AWS CLI, read-only] -->|cloudgraph collect| snap[(Snapshot JSON)]
    gaad[get-account-<br>authorization-details] --> snap
    sim[Simulated organization<br>and scenarios] --> snap
  end
  subgraph engine ["packages/engine (no dependencies)"]
    direction TB
    model[model<br>ingest, validate] --> policy[policy<br>three-valued evaluation]
    catalog[(catalog<br>24,039 AWS actions)] --> policy
    policy --> attack[attack<br>fixpoint over states]
    attack --> findings[findings<br>score, explain, refute]
    findings --> remediation[remediation<br>cut, re-verify]
    remediation --> diff[diff<br>before and after]
    findings --> graphm[graph]
    findings --> report[report<br>SARIF, Markdown]
  end
  snap --> model
  report --> cli[packages/cli<br>terminal and CI]
  graphm --> web[apps/web<br>React, engine in a worker]
  diff --> cli
  diff --> web
```

## Modules

| Folder in `packages/engine/src` | Responsibility | Read first |
| --- | --- | --- |
| `model` | Turns a snapshot into an indexed environment. Reports everything it had to ignore. | `bundle.ts` (the input format) |
| `policy` | Decides one request. See [Policy evaluation](policy-evaluation.md). | `authorizer.ts` |
| `catalog` | Every AWS action with access level, resource types and condition keys. | `catalog.ts` |
| `attack` | Finds everything an identity can turn its permissions into. See [Attack engine](attack-engine.md). | `engine.ts` |
| `findings` | Groups paths into findings, scores them, and explains what stopped the near misses. | `analyze.ts`, `refute.ts` |
| `remediation` | Finds the cheapest set of changes that cuts the paths without breaking what is in use. See [Remediation](remediation.md). | `plan.ts` |
| `diff` | Compares two environments. | `compare.ts` |
| `graph` | Nodes and edges for display. | `model.ts` |
| `report` | SARIF 2.1.0 and Markdown. | |
| `simulate` | The Larkspur Pay organization, the scenario pairs, and a generator for benchmarks. | `scenarios.ts` |

## How a snapshot becomes a finding

```mermaid
sequenceDiagram
  participant UI as CLI or browser worker
  participant M as model
  participant E as attack engine
  participant A as authorizer
  participant F as findings
  UI->>M: parseEnvironment(json)
  M-->>UI: environment and warnings
  UI->>F: inspect(environment)
  loop every identity and outsider
    F->>E: explore(subject)
    E->>A: can this state do X on Y?
    A-->>E: allow, deny, or allow if these conditions hold
    Note over E: apply the effect, then ask again<br>with the changed state
    E-->>F: cheapest derivation of every reachable state
  end
  F->>F: group by cause, score, find covered findings
  F->>E: what almost worked, and which control stopped it?
  F-->>UI: findings, refutations, traces
```

## Decisions

**An engine without dependencies.** The analyzer handles sensitive data and its answers have to be explainable to the last statement. About 10,000 lines of own code are easier to audit than a dependency tree. The dependencies in this repository build, test or display; none of them decides anything.

**A browser app instead of a service.** The production build carries a content security policy with `connect-src 'none'`. The page cannot send an imported snapshot anywhere, even if one of its libraries tried to. It also makes the demo a set of static files.

**A worker for the engine.** A plan takes a second or two. It runs outside the main thread, reports progress, and leaves the interface responsive.

**Immutable environments.** Every what-if works on a copy that shares all unchanged objects. That is why a plan can afford to re-analyze the whole organization dozens of times.

**Data instead of code for techniques.** Most escalation techniques are rows in [`techniques.ts`](../packages/engine/src/attack/techniques.ts): which actions, on what, passed to which service. Adding one is usually a few lines and a scenario pair.
