# Limitations and threat model

## What CloudGraph assumes about attackers

They control one starting point: an identity, a workload, a third-party account, or nothing at all. They know the environment and use only the AWS API. They can meet conditions under their own control, such as a session name, and they need luck for those that are not, such as MFA.

Out of scope: software vulnerabilities, network paths (a security group that blocks SSH does not matter for `ssm:StartSession`), social engineering, and other clouds.

## What is not modelled

These can lead to wrong results. Those marked ▲ can hide a real path.

| Topic | Effect |
| --- | --- |
| Session policies and session tags ▲▼ | Sessions are evaluated without them. |
| KMS grants ▲ | Only key policies and IAM decide on decryption. |
| The root user ▲ | Not explored as an attacker or as a target. |
| S3 ACLs, access points, presigned URLs ▲ | Only bucket policies and public access blocks count. |
| `ec2:RunInstances` ▼ | Checked on the instance only, not on images, subnets and so on. Can report a path that a subnet restriction prevents. |
| Several policy versions ▼ | `SetDefaultPolicyVersion` counts as access to all versions together. |
| Many attachable policies ▲ | At most 40 candidates are tried when a condition limits which policies can be attached. |
| Tags on resources ▲ | Tags on identities count as something an attacker may change. Tags on existing resources and roles as *targets* do not. |
| Tags that may take some values only ▲ | A tag counts as changeable if every value that policies look for may be set. |
| Partitions other than `aws` ▲ | GovCloud and China are not supported. The import warns about them. |
| Some ways into a role ▲ | Cognito identity pools, StackSets, CodeDeploy, and overriding the role of an existing ECS task definition. These are the eight AWS entries of [pathfinding.cloud](https://pathfinding.cloud) that CloudGraph lacks (list of December 2026: `bedrock-005`, `cloudformation-003` and `-004`, `codedeploy-001`, `cognitoidentity-001`, `ecs-007` to `-009`). |
| Exit from an administered account ▲ | Once an account is administered, only ways into other accounts are explored further. |
| Data shared with the whole organization | Deliberate sharing is not treated as an attack goal. |
| Granted actions | Counted per action, without regard to resources. |
| Time for a fix plan | Every change is followed by a full analysis. With a thousand principals or more, a plan takes minutes. See [benchmarks](benchmarks.md). |

▲ may miss something, ▼ may report too much.

## What the input cannot tell

- `collect` records which roles, buckets, keys, functions and so on exist. It does not read secrets, so it cannot know that one holds an access key. Add `credentialsFor` to the resource by hand.
- Whether an account is production, or which administrators are approved, is a decision of the organization. Without annotations, accounts count as *unknown*, and every administrator is reported.
- A snapshot is a moment. Run it regularly, or in CI.
- **`collect` has only been tested against a stand-in for the AWS CLI, not against a live account.** The rest of the project works on synthetic data by design. Treat the first run on a real account as a trial, and read its warnings.

## Generated commands

They are written to be reviewed, not piped into a shell. None of them has been run against AWS so far. Infrastructure that is managed by Terraform or CloudFormation should be changed there.

## Handling snapshots

A snapshot describes how to attack an account. Files called `*.snapshot.json` and the folder `local/` are ignored by Git. The web app keeps an imported file in memory and has no way to send it anywhere. Names from a snapshot are treated as untrusted text in the terminal, in Markdown and in the browser.

## Authorized use

Analyze accounts that you own or have written permission to assess. CloudGraph only reads, and it contains no code that carries out an attack.
