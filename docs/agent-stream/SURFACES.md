# Agent Stream surfaces

List, read, create, change, and delete the surfaces of an Agent Stream. A surface is one route that callers send requests to, such as an `llm` surface in front of a model provider. Agent Stream's API calls a surface a pipe and serves surfaces at `/v1/pipes`.

To add or change a cost or safety feature of a surface, such as a rate limit or a budget, see [Surface features](SURFACE_FEATURES.md).

## Commands at a glance

| Command | What it does |
| --- | --- |
| [`surfaces list`](#list-and-read-surfaces) | List surfaces: id, name, type, provider, model, status, route, and when each was last saved. `--type llm` or `--type ide` shows the columns of that kind's dashboard page |
| [`surfaces get <id-or-name>`](#list-and-read-surfaces) | Show one surface as the whole JSON document Agent Stream keeps |
| [`surfaces create`](#create-a-surface) | Create a surface from flags or a complete JSON document |
| [`surfaces update <id-or-name>`](#change-a-surface) | Change fields with `--set`, `--unset`, `--add`, and `--remove`, or replace the surface with a JSON document |
| [`surfaces delete <id-or-name>`](#delete-a-surface) | Delete a surface |

All commands start with `fabric agent-stream`. Each command that names a surface takes its ID or its name, which is looked up in the surface list; a name two surfaces share is refused with their IDs. Reading needs the `pipes.view` permission. Creating and changing need `pipes.edit`, and `update` also needs `pipes.view`, since it reads the surface before it saves it. Deleting needs `pipes.delete`. Looking a name up reads the surface list, so a name also needs `pipes.view`. Without it, pass the ID. A one-word name is then sent as an ID, since the two can't be told apart, and Agent Stream answers `Pipe not found`.

## List and read surfaces

```sh
fabric agent-stream surfaces list
fabric agent-stream surfaces list --type llm
fabric agent-stream surfaces get s-1a2b3c4d5e6f
fabric agent-stream surfaces get "Sales hook"
```

`surfaces list` prints the columns `ID`, `NAME`, `TYPE`, `PROVIDER`, `MODEL`, `STATUS`, `ROUTE`, and `UPDATED`. `PROVIDER` and `MODEL` show `-` for a surface that is not an `llm` surface. `UPDATED` is when the surface was last saved. `--type llm` adds `LAST USED`. Use `--output json` for the full surfaces.

`--type` lists one kind of surface, with its ID first and then the columns of that kind's dashboard page:

| `--type` | Columns |
| --- | --- |
| `llm` | `ID`, `NAME`, `ACCESS POINT`, `PROVIDER`, `MODEL`, `STATUS`, `PROMPT GUARD`, `JUDGE`, `JURY`, and `LAST USED` |
| `ide` | `ID`, `NAME`, `ROUTE`, `MODELS`, and `STATUS` |

`surfaces get` prints the whole surface as JSON, with either output format.

Good to know:

- `list` leaves deleted surfaces out.
- Webhook surfaces show only in the plain `list`, since `--type` takes `llm` or `ide`.
- `LAST USED` needs the `dashboard.view` permission. When the usage numbers can't be read, it shows `-` and a note on standard error says why: the missing permission for a 403, otherwise the status or error.
- `get` still returns a deleted surface by its ID, with `status` set to `deleted`, because Agent Stream keeps it for its usage history. A name is looked up in the list, which leaves deleted surfaces out, so pass the ID.

## Create a surface

From flags, an `llm` surface and a webhook surface:

```sh
fabric agent-stream surfaces create --name "Support bot" --type llm \
  --set pipe_type.provider.provider_type=openai \
  --set pipe_type.provider.model=gpt-4o-mini \
  --set pipe_type.provider.api_key_secret=openai-key
fabric agent-stream surfaces create --name "Sales hook" \
  --set pipe_type.type=webhook \
  --set pipe_type.endpoint=https://hooks.example.com/in
```

```text
Created surface, id: 's-1a2b3c4d5e6f'
```

`api_key_secret` names the `secret_id` of a secret that already exists, here one made with `fabric agent-stream secrets create --secret-id openai-key`. Agent Stream refuses a surface whose secret it can't find, with `Secret reference is not accessible`. See [Secrets and credentials](SECRETS_AND_CREDENTIALS.md).

From a JSON document, checked first with `--dry-run`:

```sh
fabric agent-stream surfaces create --file surface.json --dry-run
fabric agent-stream surfaces create --file surface.json
```

| Flag | Meaning |
| --- | --- |
| `--name` | Surface name. Required unless `--file` is given |
| `--description` | What the surface is for |
| `--id` | ID for the new surface. Defaults to `s-` and 12 random hex digits |
| `--type` | `llm` for a surface that serves model calls, or `ide` for one that lists other surfaces' models for an IDE (Agent Stream's `ide_catalog`). It sets `pipe_type.type`, so it can't be given with `--set pipe_type.type`. For a webhook surface, use `--set pipe_type.type=webhook` |
| `--set <path>=<value>` | Any other field, as a dot path such as `pipe_type.provider.model`. Repeatable |
| `--file`, `-f` | JSON document of the surface, or `-` for standard input |
| `--dry-run` | Print the document that would be sent, and send nothing |

The CLI checks these before the token or the surface is sent:

- `pipe_type.type` is `llm`, `webhook`, or `ide_catalog`.
- An `llm` surface has a `pipe_type.provider` object, and an `ide_catalog` surface has a `pipe_type.config` object, such as `--set 'pipe_type.config={"members":[]}'` for an empty catalog.
- `status`, if given, is `enabled` or `disabled`.
- Every top-level field name is one Agent Stream knows, because Agent Stream drops a field it does not know without an error. Names below the top level are not checked, since there is no stored surface to compare them with.
- The id holds only letters, digits, `-`, and `_`, up to 128 characters.

Good to know:

- `--set` can't fill `id`, `created_at`, `updated_at`, `tenant_id`, or `owner_user_id`. Use `--id` for the id. Agent Stream sets `updated_at`, and `owner_user_id` to the user who creates the surface. Give `created_at` or `tenant_id` in `--file` instead, where Agent Stream checks `tenant_id` against your token.
- With `--file`, the document is sent as it is, except that the CLI adds `id` (from `--id`, else a generated one) and `created_at` (the current UTC time) when the document has none. A document with an `id` other than `--id` is refused.
- An id can't be one an earlier surface used, deleted surfaces included.
- `--dry-run` needs no saved connection. With `--output json` it prints the same preview as `update --dry-run`.
- Table output prints the new surface's id. `--output json` prints the surface Agent Stream answered with.

## Change a surface

Change single fields, checked first with `--dry-run`:

```sh
fabric agent-stream surfaces update s-1a2b3c4d5e6f --set rate_limit.requests_per_minute=120 --dry-run
fabric agent-stream surfaces update s-1a2b3c4d5e6f --set rate_limit.requests_per_minute=120
```

```text
Changes:
  rate_limit.requests_per_minute: 60 -> 120
Save these changes to surface 'Sales hook' (s-1a2b3c4d5e6f)? [y/N] y
Updated surface, id: 's-1a2b3c4d5e6f'
```

| Flag | Meaning |
| --- | --- |
| `--set <path>=<value>` | Set a field, as a dot path such as `judge.enabled`. Repeatable |
| `--unset <path>` | Remove a field, such as `rate_limit`. Repeatable |
| `--add <path>=<item>` | Add one item to a list. Repeatable |
| `--remove <path>=<item>` | Remove one item from a list. Repeatable |
| `--file`, `-f` | Complete surface JSON that replaces the stored surface, or `-` for standard input. Can't be used with the flags above |
| `--allow-new-field` | Let a flag or `--file` add a field inside an object the surface already has, which that object does not have yet |
| `--dry-run` | Show what would change, and save nothing |
| `--yes`, `-y` | Save without asking |

### Values and list items

A `--set` value or an `--add` item is read as JSON when it parses (`100`, `true`, `{"enabled":true}`) and as plain text otherwise. Wrap a value in quotes to send it as text, such as `'"1.0"'`.

```sh
fabric agent-stream surfaces update s-1a2b3c4d5e6f --add usage_limits='{"id":"tokens","monthly_token_cap":1000000}'
fabric agent-stream surfaces update s-1a2b3c4d5e6f --remove usage_limits=tokens
```

`--remove` finds a text item by its value, and an object by its `id`, else its `alias`, else some of its fields given as JSON.

Good to know:

- An item already in the list is refused by `--add`. Remove it first to replace it.
- Removes run before adds, so a `--remove` and an `--add` of the same item in one command replace it in place, keeping its order.
- An added object with no `id` takes the removed item's place and `id` when it has the removed item's `alias`, or holds every field the `--remove` gave as JSON, for example `--remove usage_limits='{"monthly_token_cap":2}' --add usage_limits='{"monthly_token_cap":2,"enabled":false}'`. Otherwise it is added at the end without an `id`, so after a `--remove` by `id`, give the new object that `id`. Agent Stream refuses a `usage_limits` item with no `id`.
- `--add` on a list the surface does not have yet starts the list.
- `--set` can't set a field to `null`. Use `--unset` instead.

### Replace a surface from a file

```sh
fabric agent-stream surfaces get s-1a2b3c4d5e6f > surface.json
# edit surface.json
fabric agent-stream surfaces update s-1a2b3c4d5e6f --file surface.json
```

The file must hold the `updated_at` the surface has now, so start it from `surfaces get` or from the `--output json` of an update. A copy read before another save is refused. The file's `status`, `created_at`, `tenant_id`, and `owner_user_id` are replaced with the stored ones, with a note for each that differed.

### What the CLI checks

The CLI reads the surface, applies the change on this machine, and checks it before it sends anything:

| Check | Refused when |
| --- | --- |
| Top-level field names | A name is not one Agent Stream knows |
| Names inside an object the surface already has | The object does not have that name yet, unless `--allow-new-field` is given. This catches a typo, such as `rate_limit.request_per_minute` |
| `pipe_type.type` | It is not `llm`, `webhook`, `ide_catalog`, or the type the surface already has |
| `status` | It is not `enabled` or `disabled` |
| Fixed fields | A flag tries to change `id`, `created_at`, `updated_at`, `tenant_id`, or `owner_user_id` |
| Deleted surface | The surface is deleted |

A name inside an object the surface does not have yet, or inside a list item, is not checked. Agent Stream leaves some empty optional fields out of the surface it returns, so a correct field can look new. In that case, pass `--allow-new-field`.

`status` changes only with `--set status=enabled` or `--set status=disabled`. To delete the surface, use [`surfaces delete`](#delete-a-surface).

### How the save works

1. The CLI reads the surface again just before it saves.
2. If the surface was saved after the first read, the CLI stops with `surface '<id>' was saved by someone else after it was read, so nothing was saved`. Run the command again to change the new version.
3. Otherwise the CLI sends the whole surface.

> [!WARNING]
> Agent Stream has no version check of its own. A save that lands in the short gap between the CLI's last read and its send is still overwritten. A surface with no `updated_at` is refused, since the CLI can't tell whether it was saved meanwhile.

At a terminal with table output, `update` lists each changed field with its old and new value, then asks `Save these changes to surface '<name>' (<id>)? [y/N]`, or names only `'<id>'` when the surface has no name. Any answer other than yes prints `Aborted. Surface '<id>' was not changed.` and saves nothing. The question comes before the CLI reads the surface again, so a save by someone else while you answer still stops the command. It does not ask with `--yes`, `--dry-run`, `--output json`, or `--file -`, when nothing changes, or when standard input or standard error is not a terminal. A script you run from your own terminal does get the question, so pass `--yes` there.

After the save, table output prints the `Updated surface` line, after the list of changes when no question showed it. `--output json` prints the surface as Agent Stream has it then, read back after the save. A change that leaves the surface as it is sends nothing, and prints `Surface '<id>' already matches, so nothing was sent.`

`--dry-run` prints the same list of changes, or with `--output json` the changes and the whole new surface, and saves nothing. Agent Stream has no dry run, so its own checks, such as a route another surface uses or the block on a surface past its drift baseline, only run on a real save.

When the send fails without a clear answer, such as a timeout or a server error, the error says to check the surface with `surfaces get` before running the command again, because the surface may have been saved anyway. The full list of cases is in [Surface features](SURFACE_FEATURES.md), since `add-feature` and `remove-feature` save the same way.

## Delete a surface

```sh
fabric agent-stream surfaces delete s-1a2b3c4d5e6f
fabric agent-stream surfaces delete s-1a2b3c4d5e6f --yes
```

```text
Delete surface 'Sales hook' (s-1a2b3c4d5e6f) on https://agent-stream.example.com and its API keys (your login lists 2), usage metrics, and drift data? [y/N]
```

The surface stops serving at once. Agent Stream keeps its record, marked deleted, so usage already counted against it still resolves: `get` still returns it, `list` leaves it out, and its id can't be used again.

The delete also removes:

- the surface's usage and operational metrics,
- its drift data: dimension series, baseline, captured sessions, and run history,
- its API keys, unless Agent Stream also holds a Fabric surface with the same id, which keeps them.

Its governance records move to an archive.

Good to know:

- The command asks first unless you pass `--yes`. The question counts only the API keys your login can list, and the delete also removes keys your login can't see. When your login can't read the surface or list its keys, the question leaves out the name or the count.
- Without a terminal, the command refuses before sending anything unless `--yes` is given.
- Without `--yes`, the command reads the surface before it asks. A surface that is already deleted is refused. When the read answers 404, the command stops without asking or changing anything, because the surface doesn't exist or this login can't see it. `--yes` skips the read and sends the request anyway.

## Related

- [Surface features](SURFACE_FEATURES.md): rate limits, budgets, guardrails, routing, and failover on a surface
- [LLM providers](PROVIDERS.md): connecting a provider to a surface
- [Agent Stream quickstart](QUICKSTART.md): creating a first `llm` surface with a guardrail
- [Identity and access](IDENTITY_AND_ACCESS.md): API keys and policies for a surface
