# Agent Stream configuration

Change an Agent Stream's appliance-wide settings and your own overrides, publish its Terms of Use, manage welcome notifications, and set up the integrations it notifies through.

## Commands at a glance

| Command | What it does |
| --- | --- |
| [`settings show` / `set`](#appliance-settings) | Show or change the appliance-wide settings |
| [`settings reset --force`](#reset-appliance-settings) | Overwrite the settings with the built-in defaults |
| [`user-settings show` / `set` / `reset`](#personal-settings) | Show, change, or clear your own overrides |
| [`terms show` / `applicable` / `status` / `provider-health`](#read-terms-of-use) | Read the Terms of Use and whether you accepted them |
| [`terms draft` / `publish` / `deactivate`](#publish-terms-of-use) | Save, publish, or switch off the customer Terms of Use |
| [`notifications welcome-template show` / `set`](#notifications) | Read or replace the welcome notification template |
| [`notifications send-welcome`](#notifications) | Send a welcome notification to one user |
| [`integrations config` / `runtime-variables`](#what-agent-stream-offers) | List the integration types, categories, and variables on offer |
| [`integrations list` / `get`](#read-integrations) | List integrations, or show one |
| [`integrations create` / `update` / `delete`](#create-an-integration) | Manage integrations. `delete` asks first |

All commands start with `fabric agent-stream`. Settings, personal settings, Terms of Use, and notifications work like the Agent Gateway ones in [Gateway configuration](../GATEWAY_CONFIGURATION.md), so this page covers only what is different on Agent Stream. Agent Gateway has no `integrations` group.

## Appliance settings

```sh
fabric agent-stream settings show --output json > settings.json
echo '{"refresh_interval_seconds": 10}' | fabric agent-stream settings set --file -
```

This works like [Appliance settings on Agent Gateway](../GATEWAY_CONFIGURATION.md#appliance-settings): `set` applies a partial update, fields it leaves out stay as they are, and it prints the settings as read back after the write. Both `show` and `set` print JSON, in table output too. Agent Stream blanks `prometheus_auth_password_hash` on every answer.

The document has these fields:

| Fields | Notes |
| --- | --- |
| `audit_enabled`, `audit_categories` | Whether the audit log records policy decisions: both `audit_enabled` and the `policies` category must be on. The `identity` and `trust_checks` categories are stored but don't change what is recorded. See [Read the audit log](OBSERVABILITY.md#read-the-audit-log) |
| `prometheus_auth_enabled`, `prometheus_auth_username` | Whether [`metrics scrape`](OBSERVABILITY.md#scrape-metrics) needs a user and password |
| `metrics_retention_minutes` | [`metrics truncate`](OBSERVABILITY.md#delete-old-metrics) uses the value Agent Stream started with, so a new value counts there only after a restart |
| `appliance_id`, `connections_window_minutes`, `latency_window_minutes`, `task_activity_window_seconds`, `onboarding_channel_ttl_seconds` | Appliance-wide only. Personal settings always read them from here |
| `refresh_interval_seconds`, `log_timestamp_format`, `bucket_seconds`, `badge_threshold_minutes`, `payments_min_display`, `feature_flags` | The defaults each user can override in [personal settings](#personal-settings) |

Good to know:

- `feature_flags` and `audit_categories` each replace the stored value whole. A flag missing from `feature_flags` is removed, and a category missing from `audit_categories` is switched off. The CLI warns on standard error: `warning: 'audit_categories' replaces the stored categories; any category missing from this document is switched off`.
- `payments_min_display` is ignored here, because it is a per-user setting. Set it with [`user-settings set`](#personal-settings).
- To change the Prometheus password, send `{"prometheus_auth_password": "<password>"}` from a file, so it stays out of shell history. It is sent as plain text and hashed by Agent Stream.
- The CLI warns about fields Agent Stream will not store as sent: `payments_min_display`, `prometheus_auth_password_hash`, and `audit_events`.

### Reset appliance settings

```sh
fabric agent-stream settings show --output json > settings-backup.json
fabric agent-stream settings reset --force
```

`reset` overwrites the whole document with the built-in defaults and shows them. It clears settings rather than restoring the ones you left out:

- Prometheus authentication is switched off, and the stored password hash is erased.
- The audit log stops recording policy decisions.
- `feature_flags` is emptied and `appliance_id` is cleared.
- Every window, interval, and threshold goes back to its default.

> [!CAUTION]
> **A backup does not bring back the Prometheus password**, because `show` blanks its hash. So `reset` is refused without `--force`, and the refusal lists what it would clear. Keep the password somewhere else before you reset.

## Personal settings

```sh
fabric agent-stream user-settings show
fabric agent-stream user-settings show --overrides
echo '{"refresh_interval_seconds": 30}' | fabric agent-stream user-settings set --file -
fabric agent-stream user-settings reset
```

This works like [Personal settings on Agent Gateway](../GATEWAY_CONFIGURATION.md#personal-settings). `show` prints the effective document, appliance defaults merged with your overrides, and `show --overrides` prints only what is stored for your account. The CLI leaves out `prometheus_auth_password_hash`.

A personal override can hold:

| Field | Values |
| --- | --- |
| `refresh_interval_seconds` | 1 to 300. Agent Stream refuses other values: `Refresh interval must be between 1 and 300 seconds` |
| `log_timestamp_format` | `utc`, `local`, `relative`, or `compact` |
| `bucket_seconds` | A number |
| `badge_threshold_minutes` | At least 1 |
| `payments_min_display` | A number. Set here, because `settings set` ignores it |
| `feature_flags` | Replaces your stored flags, so a flag missing from it is cleared |

Good to know:

- `set` turns every field it carries into a personal override. Leaving a field out or sending `null` leaves it alone, so one override can't be cleared. Only `reset` clears them, all at once.
- A plain `show` document is refused without `--force`, because sending it would save every per-user field as an override. The refusal names the appliance-wide fields it carries. Start from `show --overrides` instead.
- `reset` runs without a question and touches only your account. A `show --overrides` copy taken before restores your overrides through `set`.
- On Agent Stream after v1.0.2, an access token with its own scope list is refused for `set` and `reset`, and needs `settings.view` for a plain `show`. `show --overrides` needs no scope. Use a session, or a token without a scope list. On v1.0.2 and earlier, any access token can run all of them.

## Terms of Use

### Read Terms of Use

```sh
fabric agent-stream terms show
fabric agent-stream terms applicable
fabric agent-stream terms status
fabric agent-stream terms provider-health
```

| Command | Shows |
| --- | --- |
| `show` | The Terms of Use definitions. Needs `terms.view` |
| `applicable` | The terms that apply to this Agent Stream |
| `status` | Whether you accepted the current terms: `consent_required` and `required_terms` |
| `provider-health` | The health of the upstream terms provider |

There is no command to accept terms. Until an access token's owner accepts them, Agent Stream refuses that token on every route except `terms applicable` and `terms provider-health`. So the owner accepts them in the Agent Stream dashboard. A session login can still run `terms status` and `terms applicable`, and accept with `fabric agent-stream api post /v1/terms/acceptances --file <json>`.

When Terms of Use are switched off on this Agent Stream, `applicable` answers `{"terms": []}`, `status` answers `consent_required` false, and the other commands are refused:

```text
error: this 404 means the Terms of Use feature is switched off on this Agent Stream, not that the route is missing: {"code":"TERMS_DISABLED"}
```

### Publish Terms of Use

```sh
fabric agent-stream terms draft --file terms.json
fabric agent-stream terms publish
fabric agent-stream terms deactivate
```

```json
{
  "version": "2.0",
  "title": "Acme Terms of Use",
  "url": "https://example.com/terms-2.0",
  "requires_reconsent": true
}
```

| Command | What it does |
| --- | --- |
| `draft` | Saves the customer Terms of Use draft. `url` is an absolute https URL, and `requires_reconsent` defaults to false. Saving replaces any earlier draft |
| `publish` | Publishes the draft as the current customer Terms of Use, with no question. Refused when no draft is saved (`TERMS_DRAFT_REQUIRED`), and when that `version` was already published |
| `deactivate` | Asks first, then stops the customer Terms of Use from applying. The versions published so far are kept |

Nothing applies to users until `publish`. To apply customer terms again after `deactivate`, save and publish a draft with a new `version`. All three need the `terms.edit` permission.

The `deactivate` question is `Deactivate the published customer Terms of Use on <host>? [y/N]`. Answering anything but `y` or `yes`, in any letter case, prints `Aborted. The customer Terms of Use were not deactivated.`

## Notifications

```sh
fabric agent-stream notifications welcome-template show --output json > template.json
fabric agent-stream notifications welcome-template set --file template.json
fabric agent-stream notifications send-welcome --user-id <user-id> --title "Welcome" --message "Your account is ready"
```

This works like [Notifications on Agent Gateway](../GATEWAY_CONFIGURATION.md#notifications). The template carries `title` and `message`, and Agent Stream sends it to each user approved from now on, except administrators. `set` prints `Welcome notification template updated.`, and `send-welcome` prints `Welcome notification sent.`

Agent Stream accepts any recipient ID, so the CLI looks the user up first and refuses an unknown one:

```text
error: user 'jdoe' not found: no Agent Stream user has that id, so the notification would reach nobody. Nothing was sent; `fabric agent-stream users list` lists user ids
```

A caller without the `users.view` permission can't look another user up, and is warned that the recipient went unverified instead. The lookup is an ordinary user read, so it fires any integration bound to the `user.accessed` event.

## Integrations

An integration is a sender Agent Stream notifies through, such as email, Slack, or a webhook. Each one has a `type`, a `category` that sets which runtime variables its `content` can use, its connection settings in `configuration`, and the message `content` with `${VARIABLE}` placeholders.

### What Agent Stream offers

```sh
fabric agent-stream integrations config
fabric agent-stream integrations runtime-variables
```

`config` prints `types` and `categories`. Each entry has its `enum_value`, the value a document's `type` or `category` takes, and `metadata`, such as a type's fields. `runtime-variables` lists the variables each category's `content` can use.

### Read integrations

```sh
fabric agent-stream integrations list
fabric agent-stream integrations get <id>
```

`list` prints `NAME  ID  TYPE  STATUS  DESCRIPTION`. `get` takes the ID only, and the ID `config` is refused as a reserved route before anything is sent.

An integration in the `audit` category is listed only to a caller with the `audit.view` permission, and `get` on one answers "not found" without it.

### Create an integration

```sh
fabric agent-stream secrets create --name "Ops hook" --secret-id ops-hook-url --value-stdin < hook-url.txt
fabric agent-stream integrations create --file integration.json
```

```json
{
  "name": "ops-webhook",
  "description": "Policy alerts",
  "type": "webhook",
  "category": "general",
  "configuration": {
    "url_secret_id": "ops-hook-url",
    "payload": "{\"event\": \"${EVENT_TYPE}\"}"
  },
  "content": {},
  "status": "active"
}
```

The document carries `name`, `description`, `type`, `configuration`, `content`, and `status` (`active` or `disabled`), and optionally `category` and `tenant_id`. `content` may use only the runtime variables of its category, or custom ones starting with `_`.

**Credentials are sent as secret references, not values.** A top-level `configuration` key holds a credential when it is `url`, `webhook_url`, or `redis_url`, or ends in `password`, `secret`, `secret_key`, `api_key`, `apikey`, `token`, `private_key`, `access_key`, or `credentials`. So does a `headers` entry whose name contains `auth`, `cookie`, `cred`, `key`, `pass`, `secret`, `session`, or `token`.

- Send `<key>_secret_id` with a secret's `id` or `secret_id`, and `headers_secret_id` as a map of header names to secrets.
- Only `signing_secret`, of at least 32 characters, may be sent as a value, and so may a value made only of `${VARIABLE}` placeholders.
- Agent Stream refuses an inline value, for example `Store url in Secrets and send url_secret_id`, and a URL secret that is not a URL: `the secret referenced by url_secret_id does not hold an http or https URL`.
- A secret reference needs the `secrets.view` permission. Where `secrets.reveal_values` is off, Agent Stream refuses any reference other than the delivery URL: `url` for a webhook, `webhook_url` for Slack, and `redis_url` for a Redis stream.

> [!WARNING]
> **Agent Stream does not check names, so a second create makes a copy.** When a create's answer was lost, check `integrations list` before running it again.

Table output prints `Created integration, id: '<id>'`. An `audit` integration needs the `audit.view` permission and can't carry a `tenant_id`.

### Change an integration

```sh
fabric agent-stream integrations get <id> --output json > integration.json
# edit integration.json
fabric agent-stream integrations update <id> --file integration.json
```

The document replaces `name`, `description`, `type`, `category`, `configuration`, `content`, and `status`, so send them all: a `category` left out is cleared. Agent Stream replaces with no version check, so a change someone else saved between your `get` and `update` is lost.

What happens to a value the document leaves out:

| Value | Left out | `null` |
| --- | --- | --- |
| A stored credential at the top level of `configuration`, or a credential entry of its top-level `headers` | Kept | Cleared |
| Anything else, such as a nested value or a top-level `private_key_pem` | Deleted | Deleted |

Agent Stream refuses to keep a credential when the update changes where the integration sends, so send its reference again then. The tenant does not change here; use [tenant ownership](IDENTITY_AND_ACCESS.md#tenant-ownership).

#### Hidden values

`get` hides credentials so a saved copy carries none:

- Agent Stream leaves the stored credentials at the top level of `configuration` out of its answers, and keeps them when an update leaves them out. The CLI removes any that still appear.
- At any depth, the CLI replaces everything under a credential-looking key with `<hidden; put the real value back before sending>`. It leaves `<key>_secret_id` references, empty or placeholder-only values, booleans, counts such as `max_tokens`, and descriptive fields such as `type`, `header`, `client_id`, and `region`.
- A value shaped like a credential, such as a URL with a password or an `Authorization: Bearer` line, is hidden under any key.
- A `note: hid` line on standard error names each hidden value.

Put the real value back in place of each placeholder before sending the file. `create` and `update` refuse a placeholder and send nothing, because removing the field would delete it:

```text
error: the request body still carries the placeholder <hidden; put the real value back before sending> at 'configuration.extra.api_key'; put the real value back in its place, because removing the field deletes it from the integration. `fabric agent-stream api get /v1/integrations/<ID>` prints the stored configuration as Agent Stream returns it. Neither the token nor the request was sent
```

`fabric agent-stream api get /v1/integrations/<id>` prints the stored configuration as Agent Stream returns it, apart from two cases it neither returns nor keeps. A top-level `headers` that is not an object must be entered again. Credential entries of a `headers` spelled in other letter case, such as `Headers`, must go into Secrets and `headers_secret_id`, because the webhook sends only a lowercase `headers`.

### Delete an integration

```sh
fabric agent-stream integrations delete <id>
fabric agent-stream integrations delete <id> --yes
```

The command asks first: `Delete integration '<name>' (<id>) on <host>? [y/N]`. Agent Stream also removes the integration from the trigger lists of `/v1/users/integrations`, `/v1/identities/integrations`, and `/v1/gateways/<ID>/integrations`. Without a terminal and without `--yes`, the command refuses before it sends anything. The command reads the integration first to name it. When that read answers 404, the command stops without asking or changing anything, because the integration doesn't exist or this login can't see it. `--yes` skips the read and sends the request anyway.

### Test or trigger an integration

Testing an integration, triggering one, and triggering several send real messages, so they have no command. Run them on purpose with `api`:

```sh
fabric agent-stream api post /v1/integrations/test --file test.json
fabric agent-stream api post /v1/integrations/<id>/trigger --file trigger.json
fabric agent-stream api post /v1/integrations/trigger-multiple --file triggers.json
```

## Related

- [Secrets and credentials](SECRETS_AND_CREDENTIALS.md): where integration credentials live
- [Observability](OBSERVABILITY.md): the audit log and metrics these settings control
- [Gateway configuration on Agent Gateway](../GATEWAY_CONFIGURATION.md): the shared behaviour this page builds on
