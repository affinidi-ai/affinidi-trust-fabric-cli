# Agent Stream members and teams

Register the callers of an Agent Stream as members, group them into teams, and set their limits. Agent Stream counts usage, limits, and spend against the member a call comes from and against its teams.

## Commands at a glance

| Command | What it does |
| --- | --- |
| [`members list`](#read-members) | List members with their identifiers, spend, and tokens |
| [`members get <id>`](#read-members) | Show one member, limits included |
| [`members create`](#create-a-member) | Create a member from identifiers or a JSON document |
| [`members update <id>`](#change-a-member) | Change the name, description, status, or identifiers, or replace the whole member |
| [`members limits <id>`](#member-rate-limits) | Show a member's requests per minute and tokens per minute |
| [`members set-limits <id>`](#member-rate-limits) | Set or clear a member's rate limits |
| [`members delete <id>`](#delete-a-member) | Delete a member that is in no team |
| [`teams list`](#read-teams) | List teams with their number of members, spend, and tokens |
| [`teams get <id>`](#read-teams) | Show one team and a table of its members |
| [`teams create`](#create-a-team) | Create a team, with members named by id or identifier |
| [`teams update <id>`](#change-a-team) | Change the name, description, or status, or replace the whole team |
| [`teams limits <id>`](#team-budget-and-token-cap) | Show a team's budget and token cap, and what it and its members used this month |
| [`teams set-limits <id>`](#team-budget-and-token-cap) | Set or clear a team's budget and token cap |
| [`teams add-member <team> <member>`](#add-and-remove-members) | Add a member to a team |
| [`teams remove-member <team> <member>`](#add-and-remove-members) | Remove a member from a team |
| [`teams delete <id>`](#delete-a-team) | Delete a team |

All commands start with `fabric agent-stream`. Reading members needs the `members.view` permission, creating and changing them `members.edit`, and deleting them `members.delete`. Teams work the same way with `teams.view`, `teams.edit` (adding and removing members included), and `teams.delete`. By default only administrators have any of them. `members create` reads the member list to check identifiers, and `members update`, `members set-limits`, `teams update`, `teams set-limits`, `teams add-member`, and `teams remove-member` read the record first, so they need the view permission too. Naming a member by identifier in a `teams` command, and the members table of `teams get`, need `members.view`.

A team's budget and token cap, and a member's rate limits, are set with `set-limits`; see [Limits](#limits). A member's budget, token cap, budget period, and allowed models are not set by the CLI. `update` keeps all of these as they are, `update --file` refuses a document that changes them, and `create` refuses a document that sets them.

## Members

### Identifiers

A member is recognised by its identifiers. The flags write each one as `KIND:VALUE`:

| Form | Matches a call by |
| --- | --- |
| `email:ADDRESS` | An email address, such as one in a JWT claim |
| `subject:JWT_SUBJECT` | The subject (`sub`) of a JWT |
| `api_key:KEY_NAME` | The name of the API key the call used |
| `custom:VALUE` | Any other value a surface reads, such as a header |

Agent Stream compares identifiers by value, without regard to case, surrounding spaces, or kind, so `custom:bob-key` and `api_key:bob-key` are the same identifier to it. Agent Stream itself only checks a member's first identifier against the others, so before `members create`, and before an `update` that changes identifiers, the CLI reads the member list and refuses any identifier whose value another member already has. That list holds only the members this login can see: a member in another tenant, or outside a scoped access token's reach, isn't checked, and Agent Stream may still accept a clash with it. A `create --dry-run` skips that check, since it needs no saved login. An email must have one `@` and a `.` after it. Quote a value that holds a shell character, such as `'subject:auth0|ada'`.

### Read members

```sh
fabric agent-stream members list
fabric agent-stream members get 6f1c2d3e-0000-4000-8000-000000000001
```

- Agent Stream leaves deleted members out of `list`. `get` still returns one, with `status` set to `deleted`, because Agent Stream keeps its record so usage already counted against it still resolves; its usage metrics are deleted with it.
- In table output, `list` prints `ID  NAME  STATUS  IDENTIFIERS  BUDGET  TOKENS  UPDATED`. BUDGET is the member's spend in its current budget period against its monthly budget, such as `$1.20 / $50.00`, and TOKENS is its tokens against its monthly token cap, such as `1200 / 10000`. A limit that is unset or 0 shows `no limit`. The CLI reads each member's `/usage` route for these. When one can't be read, both cells show `-` and a note on standard error says why, for example the missing `members.view` permission.
- `--output json` prints the whole members, limits included, and reads no usage.

### Create a member

```sh
fabric agent-stream members create --name "Ada Lovelace" \
  --identifier email:ada@example.com --identifier 'subject:auth0|ada'

fabric agent-stream members create --file member.json --dry-run
```

| Flag | Meaning |
| --- | --- |
| `--identifier KIND:VALUE` | An identifier. At least one is required with flags; repeat for more. The first names the member when it has no name |
| `--name` | Display name |
| `--description` | What the member is |
| `--file` | A complete member document (`-` reads standard input). Can't be combined with the flags above |
| `--dry-run` | Print the member and send nothing. Needs no saved login |

Agent Stream gives each new member an id of its own. The CLI sends an empty `id`, replacing any in `--file`, and table output prints the new id.

### Change a member

```sh
fabric agent-stream members update 6f1c2d3e-0000-4000-8000-000000000001 --status disabled

fabric agent-stream members update 6f1c2d3e-0000-4000-8000-000000000001 \
  --remove-identifier email:ada@old.example --add-identifier email:ada@example.com
```

- `--add-identifier` refuses one the member already has, and one whose value another member this login can see has, of any kind. `--remove-identifier` refuses one it lacks, and refuses to remove the last one. Removes run before adds.
- A disabled member's calls are refused.
- A deleted member can't be changed.
- How the save works, `--file` and `--dry-run` included, is in [How changes are saved](#how-changes-are-saved).

### Delete a member

```sh
fabric agent-stream members delete 6f1c2d3e-0000-4000-8000-000000000001
```

- A member still in a team can't be deleted. Remove it from each team first; Agent Stream's refusal names the teams.
- A built-in member, such as `anonymous`, can't be deleted. Disable it instead.
- Agent Stream keeps the deleted member's record, so usage already counted against it still resolves, and stops recognising callers by its identifiers. The member's usage metrics are deleted.
- The command asks `Delete member '<name>' (<id>) on <host> and its usage metrics? [y/N]` before it deletes, and only `y` or `yes` goes ahead. Pass `--yes` (or `-y`) to skip the question, for scripts. Without a terminal and without `--yes`, it refuses before sending anything. The command reads the member first to name it. When that read answers 404, the command stops without asking or changing anything, because the member doesn't exist or this login can't see it. `--yes` skips the read and sends the request anyway.

## Teams

### Read teams

```sh
fabric agent-stream teams list
fabric agent-stream teams get 0b7e4a52-0000-4000-8000-000000000001
```

- `list` prints `ID  NAME  STATUS  MEMBERS  TEAM BUDGET  TEAM TOKENS  UPDATED`. MEMBERS is the team's number of members. TEAM BUDGET is this calendar month's spend against the team's monthly budget, such as `$1.20 / $50.00`, and TEAM TOKENS is this month's tokens against its monthly token cap, such as `1200 / 10000`. A limit that is unset or 0 shows `no limit`. The CLI reads each team's `/usage` route for these, as `teams limits` does. When one can't be read, both cells show `-` and a note on standard error says why. `--output json` prints the teams as Agent Stream returns them and reads no usage. Agent Stream leaves deleted teams out.
- Agent Stream keeps only member ids on a team. In table output, `teams get` prints the team, then a table of its members read from `members list`, with "(not listed)" for a member that is deleted or not visible to you. When the members can't be read, a warning says why and the table shows only each member's id. `--output json` prints the team only.

### Create a team

```sh
fabric agent-stream teams create --name Research \
  --member email:ada@example.com --member 6f1c2d3e-0000-4000-8000-000000000002
```

| Flag | Meaning |
| --- | --- |
| `--name` | Display name. Required with flags |
| `--member` | A member, by id or identifier. Repeatable |
| `--description` | What the team is for |
| `--file` | A complete team document (`-` reads standard input). Can't be combined with the flags above |
| `--dry-run` | Print the team and send nothing. Needs a saved login only to look up members named by identifier |

A member named by identifier is looked up in `members list`. The command stops, sending nothing, when the identifier matches no member or more than one. As with members, Agent Stream gives each new team its own id.

### Change a team

```sh
fabric agent-stream teams update 0b7e4a52-0000-4000-8000-000000000001 --name "Applied research"
```

`update` keeps the team's members, budget, and token cap. A disabled team no longer counts its members' calls. See [How changes are saved](#how-changes-are-saved).

### Add and remove members

```sh
fabric agent-stream teams add-member 0b7e4a52-0000-4000-8000-000000000001 email:ada@example.com
fabric agent-stream teams remove-member 0b7e4a52-0000-4000-8000-000000000001 api_key:billing-job --dry-run
```

- The member is named by id or identifier, as for `teams create`.
- A member already in the team, for `add-member`, or not in it, for `remove-member`, sends nothing.
- Agent Stream makes the change to the team as it is stored, so nothing else in the team is overwritten.
- Table output lists the team's member ids before and after. `--dry-run` shows the same and sends nothing.
- Removing a member from a team keeps the member.
- A deleted team is refused, as `teams update` refuses it. Agent Stream itself would add a member to a deleted team, where it counts nothing.

### Delete a team

```sh
fabric agent-stream teams delete 0b7e4a52-0000-4000-8000-000000000001
```

Its members stay, and its usage metrics are deleted. A built-in team, such as `anonymous`, can't be deleted; disable it instead. The command asks before it deletes, and only `y` or `yes` goes ahead. Pass `--yes` (or `-y`) to skip the question, for scripts. Without a terminal and without `--yes`, it refuses before sending anything. The command reads the team first to name it. When that read answers 404, the command stops without asking or changing anything, because the team doesn't exist or this login can't see it. `--yes` skips the read and sends the request anyway.

## Limits

### Team budget and token cap

```sh
fabric agent-stream teams limits 0b7e4a52-0000-4000-8000-000000000001

fabric agent-stream teams set-limits 0b7e4a52-0000-4000-8000-000000000001 --monthly-budget-usd 250 --dry-run
fabric agent-stream teams set-limits 0b7e4a52-0000-4000-8000-000000000001 \
  --monthly-token-cap 2000000 --clear budget
```

`teams limits` prints the team's spend and tokens this month against its limits, then what each member used:

```text
THIS MONTH  USED    LIMIT
spend       $12.50  $100.00
tokens      1200    none

Members:
ID     NAME  SPENT   TOKENS
m-ada  Ada   $12.50  1200
```

- The team's spend and tokens count from the 1st of the month (UTC). A member's spend and tokens count all its calls, in every team, over its own budget period, so together they can come to more than the team's.
- `none` means no limit is set. `none (stored as 0)` means the team stores 0 (set outside the CLI), which Agent Stream also reads as no limit.
- Agent Stream leaves out a member this login can't see. A note on standard error then says how many were left out, and that this login can't save the team's limits; the team's totals still count them.
- A disabled team gets a note on standard error, since Agent Stream does not check its limits.
- `--output json` prints Agent Stream's usage answer as it is.
- A deleted team is refused, since Agent Stream no longer applies its limits.

Once a team has reached its budget or its token cap for the month, Agent Stream refuses its members' calls, with four exceptions:

- Agent Stream checks limits only on a surface whose `team_attribution` has `enabled` and `enforce` set, both off by default. On any other surface the calls run.
- The budget counts only the cost Agent Stream bills, so a spent budget refuses only calls on a platform key. A call on the caller's own key or the customer's stored key still runs. The token cap counts every token.
- Agent Stream does not check the limits of a disabled team.
- Agent Stream checks a limit once per request, so a request already running when the limit is reached finishes and can go past it.

Two Agent Stream instances serving at once can each spend up to a team's budget or token cap before seeing the other's spend.

| Flag | Meaning |
| --- | --- |
| `--monthly-budget-usd USD` | Monthly budget in US dollars, such as `250` or `99.50`, above 0 and in whole cents |
| `--monthly-token-cap TOKENS` | Monthly token cap |
| `--clear budget` or `--clear token-cap` | Remove a limit, so the team has none. Repeatable |
| `--dry-run` | Show the changes and save nothing |

### Member rate limits

```sh
fabric agent-stream members limits 6f1c2d3e-0000-4000-8000-000000000001

fabric agent-stream members set-limits 6f1c2d3e-0000-4000-8000-000000000001 --requests-per-minute 60
fabric agent-stream members set-limits 6f1c2d3e-0000-4000-8000-000000000001 \
  --tokens-per-minute 100000 --clear requests-per-minute
```

`members limits` prints:

```text
LIMIT                VALUE
requests per minute  60
tokens per minute    none
```

With `--output json` it prints `{ "id": "...", "requests_per_minute": 60, "tokens_per_minute": null }`, with `null` for a limit that is not set. A limit of 0, set outside the CLI, gets a note on standard error, since it refuses every call from the member on a surface that checks limits. The member's budget, token cap, and allowed models are in `members get`. A deleted member is refused.

Agent Stream refuses a call from the member once it has made that many requests, or used that many tokens, in the last 60 seconds. Each Agent Stream instance counts on its own and starts again from 0 when it restarts, so with two instances serving, a member can get about twice the limit. Agent Stream checks rate limits only on a surface whose `team_attribution` has `enabled` and `enforce` set, both off by default; on any other surface the calls run. `set-limits` keeps the member's budget, token cap, budget period, and allowed models as they are.

| Flag | Meaning |
| --- | --- |
| `--requests-per-minute REQUESTS` | Requests a minute, up to 4294967295 |
| `--tokens-per-minute TOKENS` | Tokens a minute |
| `--clear requests-per-minute` or `--clear tokens-per-minute` | Remove a limit, so the member has none. Repeatable |
| `--dry-run` | Show the changes and save nothing |

### Why 0 is refused

Agent Stream reads 0 differently from one limit to the next, so `set-limits` refuses 0 for every limit and says what to run instead:

| Limit | What Agent Stream does with 0 | Run instead |
| --- | --- | --- |
| Team budget or token cap | Treats it as no limit | `--clear budget` or `--clear token-cap` |
| Member requests or tokens per minute | Refuses every call from the member, on a surface that checks limits | `--clear requests-per-minute` or `--clear tokens-per-minute` to remove the limit, or `members update <id> --status disabled` to block the member |

A negative budget, a budget with more than two decimals (it would show rounded to the cent), a budget over 1000000000000 US dollars, a budget written with an exponent such as `1e3` or that is not a number, and a whole number too large for its field are refused too. Every refusal comes before anything is sent.

### How limits are saved

`set-limits` saves the change the way `update` does, described in [How changes are saved](#how-changes-are-saved): it reads the record, changes only the limits, reads it again and stops if someone else saved it meanwhile, and sends the whole record. `--clear` leaves the field out of the record sent, which Agent Stream stores as no limit. Limits the record already has send nothing. A flag and a `--clear` of the same limit are refused. Reading needs the view permission and saving the edit permission, as for `update`.

Agent Stream checks every member of a team on each save, so `teams set-limits` works only when every member of the team still exists, belongs to no tenant other than the team's, and is visible to this login. Otherwise Agent Stream answers `Member reference is not accessible`, and the CLI adds to that error why the save was refused. `teams limits` notes how many members this login can't see.

## How changes are saved

Agent Stream replaces the whole member or team on every save and has no version check. So `update` and `set-limits` work like this:

1. The CLI reads the record and makes the change on this machine.
2. For `update`, it checks the result the way Agent Stream would, and refuses a field name Agent Stream does not know, because Agent Stream would drop it without an error. `set-limits` changes only limit values it has already checked.
3. It reads the record again, and stops with nothing saved if someone else saved it in the meantime. A save that lands in the short gap before the send is still overwritten.
4. It sends the whole record. A change that leaves the record as it was sends nothing.

When step 3 stops, run a flag change again to apply it to the record as it is now. For `update --file`, get a fresh copy, make the change to it again, and update again; the error says which, and names the command that prints the copy.

`--file` replaces the whole record. It must carry the record's current `updated_at`, so start from a fresh copy: `members get <id>`, or `teams get <id> --output json`, since `teams get` adds a members table in table output. A copy read before another save is refused. Its `created_at`, `updated_at`, `tenant_id`, `system`, `auto_provisioned`, and `test_fixture` are replaced with the stored ones, with a note for each that differed. A member document can't have both `identifiers` and the older `identifier`, which Agent Stream can't read together. Its budgets and limits must match the stored ones, and any it leaves out are kept. A deleted record can't be changed.

If Agent Stream's answer to a create or a save is lost, after a timeout, a dropped connection, or a 502 or 504 from a proxy in front of it, Agent Stream may have applied it anyway, and the error says so. Pressing Ctrl-C while a create or save is running prints nothing, and the change may have been applied too. Check with `members list`, `teams list`, or `get` before running the command again: Agent Stream allows two teams with one name, so a repeated `teams create` makes a second team.

After a save, table output lists each changed field with its old and new value, and `--output json` prints the record as Agent Stream answered the save, which can go straight back to `--file`. `--dry-run` shows the changes and saves nothing; with `--output json` it prints `{ "dry_run": true, "changes": [...], "after": {...} }`.

## Identities that ask first

`fabric agent-stream identities` manages the did:webvh identities of an Agent Stream with the same commands as [Agent Gateway identities](../IDENTITY_AND_ACCESS.md#identities), and `--help` on each command lists its options. Three of them can't be undone, so on Agent Stream they ask first:

| Command | The question |
| --- | --- |
| `identities rotate-keys <id>` | `Rotate the signing keys of identity '<did>' (<id>) on <host>? The old key stops working at once, and this cannot be undone.` |
| `identities transfer <id> --file transfer.json` | `Transfer identity '<did>' (<id>) on <host> to <new_controller>? This cannot be undone.` The file is read first, so a missing file or one without `new_controller` is refused before the question. |
| `identities deactivate <id>` | `Deactivate identity '<did>' (<id>) on <host>? This cannot be undone.` |

Only `y` or `yes`, in any letter case, goes ahead. Pass `--yes` (or `-y`) to skip the question, for scripts. Without a terminal and without `--yes`, the command refuses and changes nothing. With `--file -`, standard input carries the document and can't answer the question, so pass `--yes`.
