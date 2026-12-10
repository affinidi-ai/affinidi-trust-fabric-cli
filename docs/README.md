# Repository Documentation

The documents here explain what the Affinidi Trust Fabric CLI does, how it is built, and how to change it. They describe the checked-out revision exactly, including how each command behaves against the gateway and the edge cases it handles.

The hosted [Affinidi Trust Fabric documentation](https://docs.affinidi.com/products/affinidi-trust-fabric/) covers the products themselves: what Agent Gateway and Agent Stream are, how to deploy and operate them, and their concepts.

## Start Here

| Document | Scope |
| --- | --- |
| [README](../README.md) | What the CLI is, installing it, and a quickstart |
| [Authentication](AUTHENTICATION.md) | Signing in to either product, saved connections, session lifetime, personal access tokens, and the check that stops a command aimed at the other product |
| [Agent Stream quickstart](agent-stream/QUICKSTART.md) | Signing in to an Agent Stream, putting a model behind a surface with a guardrail, and reading the audit event of a request |
| [Project glossary](../CONTEXT.md) | The terms used in commands, help text, and these documents |
| [Scripting and output](SCRIPTING_AND_OUTPUT.md) | How results and errors print, JSON output, environment variables, and exit codes |
| [Interactive shell](INTERACTIVE_SHELL.md) | Running Agent Gateway or Agent Stream commands without the `fabric agent-gateway` or `fabric agent-stream` prefix |

## Agent Gateway Commands

| Document | Command groups |
| --- | --- |
| [Agent Surfaces](SURFACES.md) | `surfaces`: create and edit surfaces, the `--set`/`--add` path syntax, dry runs, features, transit points, and tool gate previews |
| [Identity and access](IDENTITY_AND_ACCESS.md) | `users`, `identities`, `api-keys`, `tenant-ownership`, `jwt-verification-strategies`, and their request documents |
| [Secrets and credentials](SECRETS_AND_CREDENTIALS.md) | `secrets`, `certificates`, and `delegation-vault` |
| [Observability](OBSERVABILITY.md) | `audit`, `payments`, `metrics`, `logs`, and the dashboard endpoints left to `api` |
| [Gateway configuration](GATEWAY_CONFIGURATION.md) | `runtime`, `settings`, `user-settings`, `terms`, and `notifications` |

Every command also documents its options in its help text: `fabric agent-gateway <group> <command> --help`.

## Agent Stream Commands

Start with the [Agent Stream quickstart](agent-stream/QUICKSTART.md). Signing in and saved connections are in [Authentication](AUTHENTICATION.md#agent-stream).

| Document | Command groups |
| --- | --- |
| [Governance and drift](agent-stream/GOVERNANCE_AND_DRIFT.md) | `governance` and `drift`: governance records, chain checks, drift verdicts, baselines, and replay runs |
| [Prompt templates](agent-stream/PROMPTS.md) | `prompts`: create, version, preview, and roll back prompt templates |
| [Members and teams](agent-stream/TEAMS.md) | `members` and `teams`: register callers by identifier, group them into teams, add or remove members, and set team budgets, token caps, and member rate limits; also which `identities` commands ask first |
| [LLM providers](agent-stream/PROVIDERS.md) | `providers`: the Model catalog's built-in and custom providers, their models, and prices, and connecting a provider to a surface |
| [Surfaces](agent-stream/SURFACES.md) | `surfaces list`, `get`, `create`, `update`, and `delete`: read surfaces, create one from flags or a JSON document, change fields with `--set`, `--unset`, `--add`, and `--remove`, and delete one |
| [Surface features](agent-stream/SURFACE_FEATURES.md) | `surfaces features`, `add-feature`, `remove-feature`, and `budget`: rate limits, cost tracking and budgets, usage limits and alerts, guardrails, routing, and failover on a surface |
| [Identity and access](agent-stream/IDENTITY_AND_ACCESS.md) | `users`, `identities`, `api-keys`, `tenant-ownership`, `jwt-verification-strategies`, and `policies`: users, did:webvh identities, Surface API keys, tenant ownership, JWT verification, and Rego policy definitions |
| [Secrets and credentials](agent-stream/SECRETS_AND_CREDENTIALS.md) | `secrets`, `certificates`, `credential-providers`, and `delegation-vault`: secrets, TLS certificates, OAuth and API-key providers, and delegated grants |
| [Connections](agent-stream/CONNECTIONS.md) | `connections`, `mediators`, and `connection-points`: Trust Fabric connections to peers, DIDComm mediators, and the invitations other appliances connect with |
| [Configuration](agent-stream/CONFIGURATION.md) | `settings`, `user-settings`, `terms`, `notifications`, and `integrations`: appliance settings and your own overrides, Terms of Use, welcome notifications, and the email, Slack, and webhook senders Agent Stream notifies through |
| [Observability](agent-stream/OBSERVABILITY.md) | `audit`, `metrics`, and `logs`: the audit log and its filters, the metrics configuration, Prometheus scrapes, OTLP checks, and log files |
| [Scripting and output](SCRIPTING_AND_OUTPUT.md#on-agent-stream), [Interactive shell](INTERACTIVE_SHELL.md#agent-stream) | `api` and `shell`: calling any Agent Stream endpoint, and running commands in one session |

Every command also documents its options in its help text: `fabric agent-stream <group> <command> --help`.

### Agent Stream versions

The guides describe Agent Stream after v1.0.2, including builds from its main branch, which still report 1.0.2 in `fabric agent-stream whoami` until the next release. On v1.0.2 and earlier, these behave differently:

| Behaviour | On v1.0.2 and earlier |
| --- | --- |
| [`connections list` and `get`](agent-stream/CONNECTIONS.md#trust-fabric-connections) need `gateways.view` from an access token with its own scope list | Any access token can read connections |
| [`mediators list` and `get`](agent-stream/CONNECTIONS.md#mediators) need `mediators.view` from an access token with its own scope list | Any access token can read mediators |
| [`user-settings`](agent-stream/CONFIGURATION.md#personal-settings) refuses `set` and `reset` from an access token with its own scope list, and a plain `show` needs `settings.view` | Any access token can run them |
| [`users delete`](agent-stream/IDENTITY_AND_ACCESS.md#delete-a-user) says whether the user was removed or kept, disabled | Always `Deleted user '<id>'`, and `null` with `--output json` |
| [`audit list --output json`](agent-stream/OBSERVABILITY.md#read-the-audit-log) carries `occurred_at` and `event_id` | The time is in `timestamp`, and there is no `event_id`. The TIMESTAMP column shows it either way |

## Development

| Document | Scope |
| --- | --- |
| [Architecture](../ARCHITECTURE.md) | How the CLI is put together and where in `src/` each part lives |
| [Build From Source](development/GETTING_STARTED.md) | Build, sign, and run this source tree locally |
| [Making Changes](development/MAKING_CHANGES.md) | Recipes for the recurring change shapes, such as adding a command |
| [Testing](development/TESTING.md) | The test layers, the scripted local server, and how to run tests |
| [Contributing](../CONTRIBUTING.md) | Contribution process and required checks |
| [Security policy](../SECURITY.md) | Private vulnerability reporting |
