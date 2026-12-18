# Agent Stream quickstart

Sign in to an Agent Stream, put a model behind a surface with a guardrail, send it a request, and read the audit event that request left.

All commands start with `fabric agent-stream`. Each step names the guide or help text with the details.

## Before you start

- A running Agent Stream and its address, here `https://stream.example.com`. To deploy one, see the hosted [Agent Stream documentation](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-stream/get-started/).
- An Agent Stream access token (`aspat_...`), or the session token of a browser signed in to Agent Stream, for an account that can manage surfaces, secrets, policies, settings, and the Model catalog, such as an administrator.
- An API key for a model provider, here OpenAI.
- `fabric` installed, as in the [README](../../README.md#install), and `jq`.

## 1. Sign in

```sh
printf '%s' "$ASPAT" | fabric agent-stream login --host https://stream.example.com --token-stdin
fabric agent-stream whoami
```

Without `--token-stdin`, `login` reads piped standard input as the token, and at a terminal asks for it without echo. The connection is saved as `default`, apart from any Agent Gateway connection; see [Agent Stream](../AUTHENTICATION.md#agent-stream) in the authentication guide.

`whoami` shows the user's `role`. With an access token it also prints a `note:` on standard error, because the token's scopes can be narrower than that role, so a command the role allows can still be refused.

## 2. Pick an LLM provider

The Model catalog lists the LLM providers Agent Stream knows, with their models and prices:

```sh
fabric agent-stream providers list
fabric agent-stream providers models openai
```

Reading the catalog needs the `llm_catalog.edit` permission. To add a provider the catalog lacks, see [Add a provider](PROVIDERS.md#add-a-provider).

The catalog holds no API keys. Save the provider's key as an Agent Stream secret, which the surface names by its `secret_id`:

```sh
printf '%s' "$OPENAI_API_KEY" | fabric agent-stream secrets create \
  --name "OpenAI" --secret-id openai-key --value-stdin --type ApiKey
```

## 3. Add a policy for the audit log

A request to a surface reaches the audit log as the decision of the surface's policy, so the surface needs one. This policy allows every request. Save it as `quickstart-allow.rego`:

```rego
package llm.policy

default allow := true
```

```sh
fabric agent-stream policies create --id quickstart-allow --name "Quickstart allow" \
  --policy-type llm --policy-file quickstart-allow.rego
```

Then turn on the audit log for policy decisions. `audit_categories` replaces the stored categories whole, so a category left out is switched off. Save the current settings, then send them back with `policies` turned on and the other categories as they were:

```sh
fabric agent-stream settings show --output json > settings-before.json
jq '{audit_enabled: true, audit_categories: ((.audit_categories // {}) + {policies: true})}' settings-before.json \
  | fabric agent-stream settings set --file -
```

`settings set` warns that `audit_categories` replaces the stored categories. That is expected here, because the document names every category. Keep `settings-before.json` for [Clean up](#clean-up).

## 4. Create a surface

An LLM Surface fronts one provider and model, at a route on the Agent Stream:

```sh
fabric agent-stream surfaces create --id quickstart --name "Quickstart" --type llm \
  --set pipe_type.provider.provider_type=openai \
  --set pipe_type.provider.model=gpt-4o-mini \
  --set pipe_type.provider.api_key_secret=openai-key \
  --set route=/llm/quickstart \
  --set 'opa_policy={"enabled":true,"policy_definition_id":"quickstart-allow"}' \
  --set 'source_auth={"type":"api_key_provider","agent_id":"quickstart","extraction":{"source":"http_header","field":"X-API-Key"}}'
```

`source_auth` makes the surface check each caller's `X-API-Key` header against the API keys issued for the surface, so it refuses every request until it has a key. Create one and keep its secret in a shell variable, because Agent Stream shows it only once:

```sh
QUICKSTART_KEY=$(fabric agent-stream api-keys create quickstart --client-id quickstart)
```

- Add `--dry-run` to `surfaces create` first to see the document without sending it.
- If `surfaces create` fails without a clear answer, such as a timeout, run `fabric agent-stream surfaces get quickstart` before you try again, because the surface may have been saved.
- `fabric agent-stream surfaces list --type llm` lists your LLM surfaces with their ID, then the columns of the dashboard's LLM page: name, access point, provider, model, status, prompt guard, judge, jury, and when each was last used. LAST USED needs the `dashboard.view` permission. When the usage numbers can't be read, it shows `-` and a note on standard error says why: the missing permission for a 403, otherwise the status or error. `--type ide` lists IDE surfaces with their ID, name, route, models, and status. The ID tells apart two surfaces with the same name.
- A surface id can't be used again, even after the surface is deleted. To run this quickstart again after cleaning up, use a new surface id in place of `quickstart` from this step on, in `agent_id` too.

## 5. Add a guardrail

Prompt guard masks sensitive values in a request before the model sees it. This one masks email addresses:

```sh
fabric agent-stream surfaces add-feature quickstart prompt-guard \
  --json '{"enabled":true,"request":[{"regex":{"action":"mask","rules":[{"builtin":"email"}]}}]}'
fabric agent-stream surfaces features quickstart
```

[Surface features](SURFACE_FEATURES.md) lists the other cost and safety features, such as rate limits, budgets, judge, and jury.

## 6. Send a request

Callers send OpenAI-style chat requests to the surface's route. This example assumes the surface is served on the same address as the management API, as on a local Agent Stream:

```sh
printf 'X-API-Key: %s\n' "$QUICKSTART_KEY" | curl https://stream.example.com/llm/quickstart/v1/chat/completions \
  -H 'content-type: application/json' \
  -H @- \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Write one line to jane@example.com"}]}'
```

## 7. Read the audit event

```sh
fabric agent-stream audit list --category policy_decision --scope pipe --limit 1
```

The newest event is the policy's decision on the request: the table shows the surface and `allow`. Add `--output json` to see the policy that decided it, in `policy_definition_id` and `policy_name`. An event never holds the request body, headers, or credentials. `fabric agent-stream audit list --help` lists the other filters.

## Clean up

```sh
fabric agent-stream surfaces delete quickstart
fabric agent-stream policies delete quickstart-allow
fabric agent-stream secrets delete openai-key
jq '{audit_enabled, audit_categories}' settings-before.json \
  | fabric agent-stream settings set --file -
```

- Delete the surface before the policy, because a surface whose policy is gone refuses every request. Deleting the surface also deletes its API keys.
- `surfaces delete`, `policies delete`, and `secrets delete` ask unless you pass `--yes`, and refuse to run without a terminal unless you do. Deleting the policy also deletes its saved versions.
- Before `secrets delete` asks, it names the surfaces whose settings use the secret. Providers, integrations, and metrics settings are not checked, and a line on standard error says so.
- The last command puts the audit log settings back as they were in `settings-before.json`.

## Next steps

- [Authentication](../AUTHENTICATION.md#agent-stream): saved connections, access tokens, and the check that stops a command aimed at the other product
- [LLM providers](PROVIDERS.md), [Surface features](SURFACE_FEATURES.md), [Governance and drift](GOVERNANCE_AND_DRIFT.md), [Prompt templates](PROMPTS.md), and [Members and teams](TEAMS.md)
- `fabric agent-stream --help` for every command group, and `fabric agent-stream shell` to work interactively
