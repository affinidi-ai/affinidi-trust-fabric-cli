# Agent Stream LLM providers

Manage the Model catalog of an Agent Stream: the LLM providers it knows, with their endpoints, models, and prices. Agent Stream uses the catalog to route calls and to work out what each call costs.

## Commands at a glance

| Command | What it does |
| --- | --- |
| [`providers list`](#read-the-catalog) | List built-in and custom providers |
| [`providers get <id>`](#read-the-catalog) | Show one provider |
| [`providers models <id>`](#read-the-catalog) | List a provider's models and prices |
| [`providers create`](#add-a-provider) | Add a provider to the custom catalog |
| [`providers update <id>`](#change-a-provider) | Change a provider with path flags, or replace it from a file |
| [`providers enable-model <id> <model>`](#models-and-prices) | Enable a model |
| [`providers disable-model <id> <model>`](#models-and-prices) | Disable a model |
| [`providers set-price <id> <model>`](#models-and-prices) | Set a model's input and output prices |
| [`providers delete <id>`](#delete-a-provider) | Delete a provider |
| [`providers connect <id>`](#connect-a-provider-to-a-surface) | Point an LLM surface at a provider, a model, and the secret holding the key |

All commands start with `fabric agent-stream`. Every one of them, reading included, needs the `llm_catalog.edit` permission, which by default only administrators have. `connect` also needs `pipes.view` and `pipes.edit` to read and change the surface, and usually `secrets.view`: Agent Stream asks for it on a save that sends a secret somewhere the surface didn't send it before.

## API keys are not in the catalog

The catalog is not the place for an API key, because it keeps every field in plain text. So `create`, `update`, and the model and price commands refuse to add a text field that may hold a credential, at any depth, or to change its value, and name the field without its value. `create` checks every field; the other commands check only the fields the change adds or changes, compared with the provider as read before it. A text field counts when:

- its name ends in one of the words `key`, `keys`, `apikey`, `apikeys`, `token`, `tokens`, `secret`, `secrets`, `password`, `passwords`, `passwd`, `passphrase`, `passphrases`, `credential`, `credentials`, `authorization`, or `bearer`, in any letter case and with `_`, `-`, or camel case between the words (`azure_key`, `github_token`, `webhook_secret`, `apiKey`, `X-Api-Key`, `Ocp-Apim-Subscription-Key`). The word must be the whole last part, so `nopassword` doesn't count;
- it sits, at any depth, in a list or object under such a name, so each item of `api_keys: ["..."]` counts, and so do `"api_key": {"value": "..."}`, `"secrets": {"primary": "..."}`, and `"credentials": {"openai": "..."}`;
- its text starts like a provider's API key: 32 characters or more starting with one of the prefixes `connect --secret` refuses (see [Connect a provider to a surface](#connect-a-provider-to-a-surface)), such as `sk-proj-...` under any name;
- its text carries a credential, such as a URL with a password (`https://user:pw@host`), a `Bearer` value, or a header line such as `X-Api-Key: ...` (a `Name: value` line in a `description`, `label`, `title`, or `name` is read as a heading, not a header);
- it is the value of a credential header or parameter, in any of these shapes:
  - an item of a `headers` list, whose `name`, `header`, or `key` names the header: `{"headers": [{"name": "x-api-key", "value": "..."}]}` (only its `value` counts);
  - the object under a `header` key: `{"header": {"name": "x-api-key", "value": "..."}}`;
  - an object with a `header` and a `value`, anywhere: `{"auth": {"header": "x-api-key", "value": "..."}}`;
  - an object with a `name` or `key` and a `value`, anywhere, whose name has no space and is named like a credential (ends in a word such as `key`, `token`, or `secret`): `{"query_params": [{"key": "api-key", "value": "..."}]}`. A name with a space is a display name, so a model `{"name": "Key Turbo", "value": "key-turbo"}` passes;
  - an entry of a `headers` map: `{"headers": {"x-api-key": "..."}}`.

A number, a true or false, a null, and a blank text are never refused for their name, so catalog fields such as `budget_tokens: 2048`, `context_window_tokens`, `cost_per_1m_tokens`, and `max_tokens: {"min": 1, "max": 4096}` pass. A name that counts things, such as `max_tokens` or `max_completion_tokens`, doesn't count either, so `param_aliases: {"max_tokens": "max_completion_tokens"}` passes. These names end in a credential word but are known catalog fields, so they pass too: a model parameter's or an entry's `key`, Agent Stream's secret-id fields `api_key_secret` and `auth_secret`, the request parameter `prompt_cache_key`, the catalog flag `requires_forward_caller_token`, and a tokenizer's `eos_token`, `bos_token`, `pad_token`, `unk_token`, `sep_token`, `cls_token`, and `mask_token`. The catalog's own `api_key_label`, `api_key_required`, and `api_key_validation` don't end in a credential word, so they pass.

A credential field the provider already holds is left as it is, so the provider can still be changed elsewhere: `set-price`, `enable-model`, `disable-model`, and `update` of other fields work. `get` and `list` still print the field, and `get`, `list`, and `models` print a warning on standard error naming its path, once per provider, never its value, saying to rotate that key and remove the field. On a built-in provider such a field comes from the catalog Agent Stream ships, so removing it with `update --unset <field>` lasts only until the next catalog refresh puts it back. On a custom provider, saved for example in the dashboard's custom catalog editor, `update --unset <field>`, or `update --file` for a field inside a list, removes it for good. A provider's key is stored in Agent Stream as a secret, and each surface that uses the provider names that secret; [`providers connect`](#connect-a-provider-to-a-surface) sets that name. The catalog only describes the key a provider expects, in fields such as `api_key_label` and `api_key_required`.

## Built-in and custom providers

Agent Stream keeps providers in two stores:

| Store | What it is | How the CLI changes it |
| --- | --- | --- |
| Built-in | The providers Agent Stream ships. A catalog refresh replaces them, undoing any change made to them | One provider at a time |
| Custom | Providers added here or in the dashboard. They survive a refresh | By sending the whole custom catalog with only the one provider changed |

`list` shows both, with a SOURCE column. Every other command finds the provider in whichever store has it, and uses that store's route. A provider id is matched exactly, so `OPENAI` and `openai` are different ids here; see [When the custom catalog blocks a save](#when-the-custom-catalog-blocks-a-save).

## Read the catalog

```sh
fabric agent-stream providers list
fabric agent-stream providers get openai
fabric agent-stream providers models openai
```

- `list` prints `ID  NAME  SOURCE  SCHEMA  ENABLED  STATUS  ENDPOINTS  MODELS`. SCHEMA is the provider's `api_schema`, STATUS is `enabled` or `disabled`, and ENDPOINTS and MODELS count the provider's endpoints and models. A provider with no `enabled` counts as enabled, because Agent Stream treats it that way.
- `list --output json` prints each provider as Agent Stream keeps it, with a `source` field added.
- In `models`, ENABLED is `no` only for a model whose `enabled` is false: Agent Stream treats a model with no `enabled` as enabled, so `enable-model` on such a model sends nothing. INPUT and OUTPUT are USD per 1,000 tokens, and `-` means the catalog sets no price.

## Add a provider

```sh
fabric agent-stream providers create --id acme-llm --name "Acme LLM" \
  --base-url https://llm.acme.example --api-schema openai

fabric agent-stream providers create --file provider.json --dry-run
```

`https://llm.acme.example` stands for your provider's real address. Agent Stream refuses a base URL that doesn't resolve to a public address, so this example host is refused as written.

| Flag | Meaning |
| --- | --- |
| `--id` | The provider's id, its `enum_value`: letters, digits, `-`, and `_`, up to 128 characters. A surface names the provider by it. Required with flags |
| `--name` | Display name. Required with flags |
| `--base-url` | The API address (`default_base_url`), without `/v1` |
| `--api-schema` | The API format the provider speaks, such as `openai` |
| `--description` | What the provider is |
| `--disabled` | Save the provider turned off (`enabled` false). Without it, the provider is saved with `enabled` true |
| `--file` | A whole provider document (`-` reads standard input). Can't be combined with the flags above |
| `--dry-run` | Read the catalog, check the provider and the custom catalog it would send as a save does, show the new provider, and save nothing |

- A new provider always goes into the custom catalog, so a refresh doesn't remove it.
- The provider is saved with `enabled` true unless `--disabled` is given or a `--file` document sets `enabled` itself. Agent Stream treats a provider with no `enabled` as on, but the dashboard's provider list shows it as disabled, so the CLI always writes it. `list` shows ENABLED `no` only for a provider whose `enabled` is false.
- Its id can't be one another provider, built-in or custom, already has, whatever its case.
- If an id is a built-in provider's, the refusal points to `providers update <id>` instead; the next catalog refresh undoes a change made that way.
- If an id is already a custom provider's, an earlier `create` may have saved it, for example one whose answer was lost after a timeout or a 502 or 504 from a proxy; see it with `providers get <id>`. Pressing Ctrl-C while a save is running prints nothing, and the change may have been saved too.
- Before the token or the provider is sent, the CLI checks the provider the way Agent Stream would: an id and a name; `api_key_validation`, when set, of `mandatory`, `optional`, or `none`; a name and a path on each endpoint; a name and a value on each model; and prices from 0 to 100 USD per 1,000 tokens. Agent Stream also requires a base URL that resolves to a public address.
- Agent Stream keeps fields it doesn't know, so the CLI doesn't refuse them, apart from a field that may hold a credential (see [API keys are not in the catalog](#api-keys-are-not-in-the-catalog)). The catalog's own `requires_forward_caller_token` is a true or false, so it passes.

## Change a provider

```sh
fabric agent-stream providers update acme-llm \
  --set default_base_url=https://llm2.acme.example --dry-run

fabric agent-stream providers update acme-llm \
  --add 'models={"name":"Acme Large","value":"acme-large"}'

fabric agent-stream providers update acme-llm --remove 'models={"value":"acme-large"}'
```

- `--set`, `--unset`, `--add`, and `--remove` take dot paths such as `default_base_url` or `hero.title`, and read values as `fabric agent-gateway surfaces update` does. Unlike there, a path can't use brackets or a list position. To change a list, give its own path to `--add` or `--remove`, or use the model commands below.
- `--add` refuses an item equal to one already in the list, and every save refuses two models with the same `value`, since a model is named by it.
- `--file` replaces the whole provider. Its `enum_value` must be the provider's id, because the id can't change; create a new provider instead.
- Agent Stream has no version or `updated_at` on a provider, so the CLI can't tell whether a `--file` was copied before someone else's save. Start from a fresh `providers get`, and save soon after.
- A built-in provider changed here is replaced again by the next catalog refresh.

How every change is saved, including the model commands:

1. The CLI reads both stores and makes the change on this machine.
2. It checks the result, as `create` does.
3. It reads again, and stops with nothing saved if, since the first read, the provider changed (for a built-in one) or anything in the custom catalog changed (for a custom one). A save that lands in the short gap before the send is still overwritten.
4. It saves the provider, or for a custom one the whole custom catalog with only that provider changed. A change that leaves the provider as it was sends nothing.

After a save, table output lists each changed field, and `--output json` prints the provider as Agent Stream answered the save. A model is named by its `value` and an endpoint by its `path`, so a price change reads `models[gpt-4o-mini].cost_per_1k_input: 0.00015 -> 0.0002`, and an added or removed model shows whole. `--dry-run` checks the provider, and for a custom provider the [entries that block every custom save](#when-the-custom-catalog-blocks-a-save), shows the changes, and saves nothing; with `--output json` it prints `{ "dry_run": true, "changes": [...], "after": {...} }`.

## Models and prices

```sh
fabric agent-stream providers disable-model openai gpt-4o --dry-run
fabric agent-stream providers enable-model openai gpt-4o
fabric agent-stream providers set-price openai gpt-4o-mini --input-price 0.00015 --output-price 0.0006
```

- A model is named by its `value`, as `providers models` lists it.
- Agent Stream hides a disabled model from the dashboard's model pickers and refuses to save a surface that uses it.
- Prices are USD per 1,000 tokens, from 0 to 100. Give `--input-price`, `--output-price`, or both. Agent Stream uses a model's catalog prices only when both are set, so `set-price` refuses to leave a model with only one: give the other price too when the model has none.
- Agent Stream uses the prices for every call on a surface that sets no price of its own, so a change changes every cost and budget figure from then on. An endpoint's own prices win over the model's.

## When the custom catalog blocks a save

Agent Stream checks the whole custom catalog on every save, so a custom entry it refuses blocks every custom create, change and delete, except deleting the blocking entry itself. With custom `acme` and `OPENAI` beside built-in `openai`, for example, `providers delete acme` is refused, because `OPENAI` would still be sent. Before it sends anything, the CLI names the entries that would still be there after the change: an id that isn't valid, an id a built-in provider also has in any case (a catalog refresh can add one), and two custom ids that differ only in case. Agent Stream reports any other problem, such as a model without a `value`, in its own error.

To clear the block, delete the entry by its exact id, such as `fabric agent-stream providers delete OPENAI`; that save is allowed because the entry is gone afterwards. This works for an id that differs from a built-in one, or from another custom one, only in case. An entry whose id isn't valid, such as `my llm`, can't be named on the command line, and a custom id exactly equal to a built-in one is refused as being in both stores: fix those in the dashboard's custom catalog. Changes to built-in providers never touch the custom catalog, so they go ahead. `get` and `models` show the exactly matching provider with a warning: Agent Stream ignores a custom provider whose id a built-in one has, so its models and prices are not the ones in use. An id that both stores have exactly can't be changed here; fix it in the dashboard's custom catalog.

## Delete a provider

```sh
fabric agent-stream providers get acme-llm > provider.json
fabric agent-stream providers delete acme-llm
```

- A custom provider is removed by sending the custom catalog without it. Surfaces that use it stop working, except for a custom entry Agent Stream ignores because a built-in provider has its id in another case: deleting that one stops nothing, and clears its block on custom saves.
- A built-in provider is deleted on its own. Agent Stream supports those providers itself, so surfaces on it keep working, but without the catalog's prices and model switches, until the next catalog refresh brings the provider back.
- `--output json` prints `{"deleted": "<id>"}` for either store.
- The command asks before it deletes, and the question says whether the provider is built-in or custom and what that does to its surfaces. Only `y` or `yes` goes ahead. Pass `--yes` (or `-y`) to skip the question, for scripts. Without a terminal and without `--yes`, it refuses before sending anything.

## Connect a provider to a surface

```sh
fabric agent-stream providers connect openai --surface s-1a2b3c4d5e6f \
  --secret openai-key --model gpt-4o-mini --dry-run
fabric agent-stream providers connect openai --surface s-1a2b3c4d5e6f \
  --secret openai-key --model gpt-4o-mini
```

`connect` changes an existing LLM surface so that its calls go to the provider, with the model and the API key you name. It sets the surface's `pipe_type.provider`: `provider_type`, `model`, `api_key_secret`, and, with `--base-url`, `base_url`.

| Flag | What it sets |
| --- | --- |
| `--surface` | The LLM surface to change (required) |
| `--secret` | The id of the stored secret that holds the provider's API key (required). See `fabric agent-stream secrets list` |
| `--model` | The model, by its `value` in `providers models`. Without it, the surface keeps its model |
| `--base-url` | Where the surface sends the provider's calls, instead of Agent Stream's default URL for the provider (the catalog's, for a custom provider). Give the host without the API version, such as `https://llm.example.com`, not `https://llm.example.com/v1`: Agent Stream adds the version path |
| `--dry-run` | Show the changes, and save nothing |

- The surface keeps only the secret's id. The key itself is never read, sent, or printed. A `--secret` that looks like an API key, 32 characters or more starting with `sk-`, `sk_`, `gsk_`, `xai-`, `AIza`, `hf_`, `r8_`, `nvapi-`, or `pplx-`, is refused, as is one that can't name a secret: 1 to 256 letters, digits, `-`, `_`, or `.`, without `..`. A secret whose id really starts that way can be given by its internal `id` from `secrets list`, which Agent Stream accepts too. A key that starts any other way isn't caught: it is taken as a secret id, shown in the change list, and sent to Agent Stream as the surface's `api_key_secret`, so check that `--secret` is an id from `secrets list`.
- A model from `--model` must be in the provider's catalog entry and enabled there, and so must the surface's own model when the surface moves to another provider. On the same provider, the surface's own model is refused only when the catalog disables it, since Agent Stream refuses to save a surface on a disabled model; one the catalog doesn't list, such as a fine-tuned model, is kept with a warning. Otherwise nothing is saved, and the error points to `providers models` or `providers enable-model`.
- `--base-url` must be an http or https URL with no user name, password, or query string, any of which could hold a key the surface would keep and print. It is refused for providers whose surface settings have no base URL, such as `anthropic`, `gemini`, `cohere`, `mistral`, and a custom provider with the `anthropic` or `gemini` API schema in any case, because Agent Stream would drop it without an error.
- `azure` and `custom` are refused: a surface describes them with other fields, such as an Azure deployment name. Set those with `surfaces update <id> --allow-new-field --set pipe_type.provider.<field>=<value>`.
- A custom provider whose id a built-in provider has in another case, such as custom `OpenAI` beside built-in `openai`, is refused before the surface is read: Agent Stream ignores that custom entry and would send the surface's calls to the built-in provider.
- On a surface already on the provider, whatever the case of its `provider_type`, its other provider settings, such as an organization id or a base URL, and its `pipe_type.endpoint_path` are kept. Its `provider_type` is saved in the catalog's spelling, so a surface saved as `OpenAI` becomes `openai`, and the changes list `provider_type`. Moving a surface to another provider keeps only `temperature`, `max_tokens`, `top_p`, `frequency_penalty`, and `presence_penalty`, and drops the rest, which belong to the provider it leaves. Without `--base-url`, Agent Stream then uses its default URL for the provider, or the catalog's for a custom provider.
- Moving a surface to a provider whose calls Agent Stream builds by adding a path to the base URL, such as `openai`, `ollama`, or a custom provider with the `openai` API schema, also sets `pipe_type.endpoint_path` to that provider's default chat endpoint, chosen as the dashboard chooses it: the catalog's `api_version_prefix` followed by the default chat endpoint, such as `/v1/chat/completions`. A provider with no endpoint in the catalog leaves it unset, so Agent Stream calls `/v1/chat/completions` under the base URL; `connect` warns about that and prints the `surfaces update ... --allow-new-field` command that sets another.
- Moving a surface to a provider whose calls go to a fixed URL, such as `anthropic` or `gemini`, removes `pipe_type.endpoint_path`. That provider ignores it, and the surface's failover targets would otherwise get the old provider's path.
- Surface variants and failover targets that name their own provider are left as they are.
- A webhook or IDE surface, and a deleted surface, are refused.

`connect` saves the way `surfaces update` does, except that in place of its field-name check it writes only the fields the provider takes on a surface. A disabled provider and a plain `http` `--base-url` get a warning; Agent Stream makes the calls, so even `http://localhost` is sent from the Agent Stream host. It reads the surface, reads it again just before saving, and stops with nothing sent if it was saved in between. A change that leaves the surface as it is sends nothing. After a save, table output lists each changed field, such as `pipe_type.provider.model: "claude-x" -> "gpt-4o-mini"`, and `--output json` prints the surface as Agent Stream has it after the save. `--dry-run` shows the same list; with `--output json` it prints `{ "dry_run": true, "changes": [...], "after": {...} }` with the whole new surface.

## Not covered here

- Refreshing the built-in catalog from its published source, and rolling a refresh back: use the dashboard, or `fabric agent-stream api post /v1/llm-providers/refresh`.
