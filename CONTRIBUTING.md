# Contributing

```bash
npm install
npm test
```

Node 22.18 or newer is needed. It runs the TypeScript sources directly, so there is no build step for the engine or the CLI during development.

| Command | What it does |
| --- | --- |
| `npm test` | Unit, property, scenario and end-to-end tests |
| `npm run typecheck` | Strict type check of all packages, tests and scripts |
| `npm run dev` | Web app with hot reload |
| `npm run bench` | Benchmarks, writes `docs/benchmarks.md` |
| `npm run dataset` | Writes `datasets/` and `scenarios/` from the code |
| `npm run docs:reference` | Writes `docs/reference.md` from the code |
| `npm run catalog:update` | Downloads the current AWS action catalog |

The comparison with an independent simulator is a separate package, because that simulator has a different license:

```bash
npm ci --prefix tools/crosscheck
npm run crosscheck -- 6000 1
```

## Rules

- **A change of the evaluation needs a source.** Link the AWS documentation in the test. If the documentation is contradictory, say so in a comment.
- **A new rule or technique needs a scenario pair**: a vulnerable environment, and one that looks the same and is safe.
- **The engine has no dependencies** and uses neither Node nor browser APIs.
- **Use synthetic data only.** Never commit anything from a real account, not even with changed names.
