# Agent Stream prompt templates

Create, version, preview, and roll back the prompt templates of an Agent Stream. A model request names a template by its id and fills in its `{{name}}` placeholders, instead of sending the whole prompt text, so a prompt can be changed in one place.

## Commands at a glance

| Command | What it does |
| --- | --- |
| [`prompts list`](#read-templates) | List templates: id, name, status, version numbers, default version. Never their messages |
| [`prompts get <id>`](#read-templates) | Show one template with its messages hidden; `--reveal` shows them |
| [`prompts create`](#create-a-template) | Create a template from text files or a JSON document |
| [`prompts update <id>`](#change-a-template) | Change the name, description, or status, or replace the whole template |
| [`prompts add-version <id>`](#add-a-version) | Add a numbered version, never overwriting one |
| [`prompts set-default <id> <version>`](#choose-the-default-version-and-roll-back) | Choose the version callers get when they name none |
| [`prompts remove-version <id> <version>`](#remove-a-version) | Remove a version that is not the default |
| [`prompts render <id>`](#preview-a-template-with-render) | Show the messages a template gives for some variables |
| [`prompts delete <id>`](#delete-a-template) | Delete a template |

All commands start with `fabric agent-stream`. Reading and rendering need the `prompts.view` permission. Creating and changing need `prompts.edit`, and deleting needs `prompts.delete`; by default only administrators have those two.

## What a template holds

```json
{
  "id": "support-greeter",
  "name": "Support greeter",
  "status": "enabled",
  "default_version": 1,
  "versions": [
    {
      "version": 1,
      "label": "first",
      "messages": [
        { "role": "system", "content": "You greet customers of {{product}}." }
      ]
    }
  ]
}
```

- `id`: what requests name the template by. Letters, digits, `-`, and `_`, up to 128 characters.
- `versions`: numbered versions, each with one or more messages (a `role` and its `content`) and an optional `label`.
- `default_version`: the version a request gets when it names none. Without it, the highest version wins.
- `status`: `enabled` or `disabled`. A disabled template can't be used or rendered.

## Read templates

```sh
fabric agent-stream prompts list
fabric agent-stream prompts get support-greeter
fabric agent-stream prompts get support-greeter --reveal
```

- `list` never prints messages, in table output or with `--output json`.
- `get` prints the template as Agent Stream keeps it, with each version's `messages` replaced by `"<hidden; pass --reveal to show>"`, in table output and with `--output json` alike. Every other field stays: the id, name, description, status, default version, each version's number, label and time, and when the template was created and last saved. So a template can be read in a terminal, a log, or an AI agent's chat without printing its prompt text.
- `get --reveal` prints the messages too, and a warning on standard error, as `governance records get --reveal` does: `warning: this output contains prompt content (the template's messages, which can hold personal data or instructions meant to stay private); do not share or log it`. The warning goes to standard error only, so `--reveal > template.json` keeps a clean copy.
- Agent Stream lists enabled templates only. A disabled template is left out of `list`, but `get` still returns it.
- `render` is unchanged: it prints the messages, since showing them is what it is for.

### Keep a copy to edit or restore

A copy to edit with `update --file`, or to restore later, needs `--reveal`:

```sh
fabric agent-stream prompts get support-greeter --reveal > template.json
```

A copy made without `--reveal` holds the placeholder in place of the messages. `update --file`, `create --file` and `add-version --file` refuse a document that still holds it, before the token or the template is sent, since saving it would replace the messages with that text. The refusal names the field that holds the placeholder. `fabric agent-stream api` refuses it too, before sending; use a `--reveal` copy there as well.

The `--output json` of `create`, `update`, `add-version`, `set-default` and `remove-version`, and the `after` of a dry run's `--output json`, hide each version's messages the same way, with a note on standard error: ``note: hid each version's messages; read them with `fabric agent-stream prompts get <id> --reveal` ``. So a copy of that output is refused by `--file` too.

## Create a template

```sh
# From text files, one per message, in order
fabric agent-stream prompts create --id support-greeter --name "Support greeter" \
  --message system=system.txt --message user=user.txt --label first

# From a complete JSON document, after checking it
fabric agent-stream prompts create --file template.json --dry-run
fabric agent-stream prompts create --file template.json
```

| Flag | Meaning |
| --- | --- |
| `--id` | Id of the new template. Required with flags |
| `--name` | Display name. Required with flags |
| `--message ROLE=FILE` | One message of version 1: its role and a text file holding its content. Required with flags; repeat for each message, in order |
| `--description` | What the template is for |
| `--label` | Label of version 1 |
| `--file` | A complete template document (`-` reads standard input). Can't be combined with the flags above. A file copied from `prompts get --reveal` carries `tenant_id`, `created_at` and `updated_at`: drop them. A copy from `prompts get` without `--reveal` is refused, since its messages are hidden. Agent Stream sets `created_at` and `updated_at` itself. It keeps a `tenant_id` from a browser session, so the copy would land in the original template's tenant, and refuses one from an access token that names another tenant or belongs to no tenant |
| `--dry-run` | Print the template, each version's messages hidden, and send nothing. Needs no saved login |

Good to know:

- A message file is read as UTF-8, and one line break at its end is dropped, since editors add one.
- With flags, version 1 becomes the default version.
- Before the token or the template is sent, the CLI checks the template the way Agent Stream would: the id, a name that is not blank, no two versions with one number, at least one message per version, each with a role, and a default version that exists. It also refuses a field name Agent Stream does not know, because Agent Stream would drop it without an error.
- The CLI also needs at least one version. This rule is the CLI's own: Agent Stream would save a template with no versions, but could not render it.

## Change a template

```sh
fabric agent-stream prompts update support-greeter --status disabled
fabric agent-stream prompts update support-greeter --name "Greeter" --description "Front desk"

# Edit the whole document, starting from a copy with its messages
fabric agent-stream prompts get support-greeter --reveal > template.json
fabric agent-stream prompts update support-greeter --file template.json --dry-run
fabric agent-stream prompts update support-greeter --file template.json
```

Agent Stream replaces the whole template on every save and has no version check. So every change (`update`, `add-version`, `set-default`, and `remove-version`) works the same way:

1. The CLI reads the template and makes the change on this machine.
2. It checks the result, as `create` does.
3. It reads the template again, and stops with nothing saved if someone else saved it in the meantime. A save that lands in the short gap before the send is still overwritten.
4. It sends the whole template. A change that leaves the template as it was sends nothing.

When step 3 stops, run a flag change or a version command again to apply it to the template as it is now. For `update --file`, get a fresh copy with `prompts get --reveal`, make the change to it again, and update again.

If Agent Stream's answer to a save or a `create` is lost, after a timeout, a dropped connection, or a 502 or 504 from a proxy in front of it, the change may have been saved, and the error says so. Pressing Ctrl-C while a save is running prints nothing, and the change may have been saved too. Check with `prompts get <id>` before running the command again.

`--file` replaces the whole template, versions included, so a version left out of the file is removed. The CLI refuses a file with no versions, since Agent Stream would save it but could not render it; to remove every version, delete the template. The file must carry the template's current `updated_at`, so start from a fresh `prompts get --reveal`. A copy read before another save is refused, and so is a copy made without `--reveal`, whose messages are hidden. The other fields Agent Stream sets, `created_at` and `tenant_id`, are replaced with the stored ones, with a note for each that differed, as `members` and `teams` do.

After a save, table output lists each change. A version shows as added, removed, or changed by its number, never by its messages. `--output json` prints the template Agent Stream answered the save with, each version's messages hidden, so for a copy to edit use `prompts get --reveal`.

`--dry-run` shows the changes and saves nothing. With `--output json` it prints `{ "dry_run": true, "changes": [...], "after": {...} }`, where `after` is the whole template that would be sent, each version's messages hidden. Agent Stream has no dry run of its own, so its own checks run only on a real save.

## Add a version

```sh
# From text files, without changing what callers get
fabric agent-stream prompts add-version support-greeter \
  --message system=system-v2.txt --message user=user.txt --label shorter

# From a JSON object, making it the default
fabric agent-stream prompts add-version support-greeter --file v3.json --make-default
```

- The new version's number is `--version`, else the file's `version`, else one more than the highest version. A number the template already has is refused, so an existing version is never overwritten.
- In a script, give `--version N`. If the answer is lost, after a timeout, a 502 or 504, or Ctrl-C, the version may have been added, and running the command again with the same `--version` is refused instead of adding a second copy.
- `--file` holds one version: `{"messages": [...], "label": "...", "version": 3}`, with `label` and `version` optional.
- Without `--make-default`, callers who name no version keep the version they get now. When the template has no `default_version`, which means callers get the highest version, the CLI sets `default_version` to that version and prints a note saying so (on a dry run too, as part of the change it shows), so the new version doesn't reach them.

## Choose the default version and roll back

```sh
fabric agent-stream prompts set-default support-greeter 1 --dry-run
fabric agent-stream prompts set-default support-greeter 1
```

There is no separate rollback. To roll back, set the default to an earlier version. Every caller that names no version gets it on their next request. Callers that name a version keep it.

## Remove a version

```sh
fabric agent-stream prompts remove-version support-greeter 2
```

- The version callers get by default can't be removed. That is the `default_version`, or the highest version when the template has none. Set another default first.
- The last version can't be removed either. Delete the template instead.
- Agent Stream keeps no copy of a removed version, so keep one with `prompts get --reveal` first if you may need it.
- The command asks before it saves, and only `y` or `yes` goes ahead. `--dry-run` asks nothing, since it saves nothing. Pass `--yes` (or `-y`) to skip the question, for scripts. Without a terminal and without `--yes` or `--dry-run`, it refuses before sending anything.

## Preview a template with `render`

```sh
fabric agent-stream prompts render support-greeter --var product=Widgets
fabric agent-stream prompts render support-greeter --version 2 --vars-file variables.json
```

- Agent Stream fills each `{{name}}` placeholder and returns the messages, without calling a model. Table output prints each message's role in brackets, then its content. `--output json` prints Agent Stream's answer, which also lists the variables the version uses.
- `--var name=value` is used as text. `--vars-file` is a JSON object; a value there that is not text is filled in as its JSON. A `--var` wins over the same name in the file.
- A missing variable is refused, with all the missing names. A disabled template can't be rendered.

## Delete a template

```sh
fabric agent-stream prompts get support-greeter --reveal > template.json
fabric agent-stream prompts delete support-greeter
```

Requests that name the template are refused from then on. A template with the same id can be created again later. The command asks before it deletes, and only `y` or `yes` goes ahead. Pass `--yes` (or `-y`) to skip the question, for scripts. Without a terminal and without `--yes`, it refuses before sending anything.
