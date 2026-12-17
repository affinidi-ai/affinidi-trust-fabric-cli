# Agent Stream secrets and credentials

Store the secrets and TLS certificates an Agent Stream uses, manage the credential providers it delegates through, and inspect or revoke the grants users have delegated.

## Commands at a glance

| Command | What it does |
| --- | --- |
| [`secrets create`](#create-a-secret) | Create a secret from flags or a JSON document |
| [`secrets list` / `get`](#read-secrets) | List secrets, or show one with its value masked |
| [`secrets update <secret> --file <json>`](#update-a-secret) | Change a secret's details or value |
| [`secrets delete <secret>`](#delete-a-secret) | Delete a secret, after a question |
| [`certificates list` / `get` / `create` / `update` / `delete`](#certificates) | Manage TLS certificates and their private keys |
| [`credential-providers list` / `get` / `create` / `update` / `delete`](#credential-providers) | Manage the OAuth 2.0 and API-key providers used for delegation |
| [`delegation-vault list` / `get`](#delegated-credential-grants) | Inspect delegated credential grants |
| [`delegation-vault revoke` / `revoke-user`](#delegated-credential-grants) | Revoke one grant, or every grant of one user, after a question |

All commands start with `fabric agent-stream`. Secrets, certificates, and delegated grants work like the Agent Gateway ones in [Secrets and credentials](../SECRETS_AND_CREDENTIALS.md), so this page covers only what is different on Agent Stream. The biggest difference: every delete and revoke asks first.

## Secrets

Other configuration refers to a secret as `$SECRET:<secret-id>`.

### Create a secret

```sh
fabric agent-stream secrets create --name "Stripe live" --secret-id stripe-live --value-stdin \
  --description "Billing API key" --type ApiKey --tag billing < stripe-key.txt
fabric agent-stream secrets create --file secret.json
```

The flags and the `--file` document are the same as in [Create a secret on Agent Gateway](../SECRETS_AND_CREDENTIALS.md#create-a-secret). Table output prints `Created secret, id: '<id>'`.

Good to know:

- The `secret_id` must be unique and can't be changed later.
- `--type` is any text and is stored as given. Leave it out for the default, `General`.
- `--value-stdin` removes one trailing line ending. Use `--file` when a final newline matters, as in a PEM block.
- An empty value is refused before the secret is sent: empty input to `--value-stdin`, or only a line ending, `--value ""`, and a `--file` document with `"value": ""`.

### Read secrets

```sh
fabric agent-stream secrets list
fabric agent-stream secrets list --tag billing
fabric agent-stream secrets get stripe-live
fabric agent-stream secrets get "Stripe live" --reveal
```

`list` prints `NAME  ID  SECRET ID  TYPE  DESCRIPTION  TAGS  CREATED  UPDATED` and never carries values. `get` takes the `id`, `secret_id`, or name, and prints the value as `<hidden; pass --reveal to show>` unless you pass `--reveal`. With `--reveal`, a `warning:` line on standard error comes before the value, so the plain-text value is not shared or logged by accident. A `secret_id` or name that matches more than one secret is refused, so pass the `id` instead.

Agent Stream sends the value only while `secrets.reveal_values` is on in its `agent-stream.json` configuration file, which it is by default. While it is off, `--reveal` prints the record without a value and says why on standard error.

### Update a secret

```sh
echo '{"description": "Billing API key", "tags": ["billing", "live"]}' \
  | fabric agent-stream secrets update stripe-live --file -
```

Fields the document leaves out keep their stored values, with one exception: `description` is always replaced. Leave it out and the stored description is cleared, so restate it. Agent Stream ignores `secret_id` in the document.

To change the value, set `"update_value": true` beside `"value"`:

```json
{"value": "sk_live_new", "update_value": true, "description": "Billing API key"}
```

Agent Stream ignores `value` unless `update_value` is `true`, and still reports success. So the CLI refuses a document that sets `value` with no `update_value` key before sending it. A document with `"update_value": false` is sent as it is, and the stored secret stays the same:

```text
error: the document sets "value" without "update_value": true, and Agent Stream would keep the stored secret; add "update_value": true to replace it, or drop "value" to leave it alone
```

A document with `"value": ""` and `"update_value": true` would blank the stored secret, so the CLI refuses it too, before sending it.

### Delete a secret

```sh
fabric agent-stream secrets delete "Stripe live"
fabric agent-stream secrets delete stripe-live --yes
```

The command asks first, naming the secret it matched. Before the question, it names the surfaces your token can see that use the secret in a key or header reference:

```text
warning: 1 surface uses secret 'stripe-live', and stops working once it is deleted:
  Billing (s-1a2b3c4d5e6f)
note: only surfaces this token can see were checked; providers, integrations, and metrics settings that use this secret are not
Delete secret 'Stripe live' (21d44b2b-...) on https://stream.example.com? [y/N]
```

Good to know:

- When no surface uses the secret, a `note:` says so instead.
- When the secret list or the surface list can't be read, a `warning:` says the check did not run, so check the surfaces yourself before you answer. The question is still asked.
- With `--yes`, nothing is checked or asked.

> [!CAUTION]
> **Agent Stream does not check whether anything still refers to the secret.** The CLI checks surfaces only, so providers, integrations, and metrics settings that use `$SECRET:<secret-id>` stop working without a warning. The `identity-hash-pepper` secret, tagged `system`, keeps caller hashes stable across restarts, and deleting it changes every caller hash.

## Certificates

```sh
fabric agent-stream certificates list
fabric agent-stream certificates get "Edge TLS"
fabric agent-stream certificates create --file certificate.json
fabric agent-stream certificates update "Edge TLS" --file certificate.json
fabric agent-stream certificates delete "Edge TLS"
```

These work like [Agent Gateway certificates](../SECRETS_AND_CREDENTIALS.md#certificates), with these differences:

- **The private key is write-only.** Agent Stream stores the `private_key_pem` that a create or an update sends and never returns it, so there is no `--reveal`.
- `update` changes only the fields the document sets. Leave out `private_key_pem` to keep the stored key, or send a new one to replace it.
- `delete` asks first, and Agent Stream does not check whether anything still uses the certificate.
- `list` prints `NAME  ID  KIND  ACTIVE  UPDATED`.

The create document carries `name` and `certificate_pem`, and optionally:

| Field | Meaning |
| --- | --- |
| `kind` | `server_leaf` (the default), `client_leaf`, or `ca` |
| `private_key_pem` | The private key, stored and never returned |
| `description`, `tags` | Free text and a list of tags |
| `expires_at` | When the certificate expires |
| `active` | Whether the certificate is in use |
| `identity_did` | The DID this certificate belongs to |
| `tenant_id` | The owning tenant. See [Tenants](#tenants) |

Pass the certificate's `id` or name. Looking a name up needs the `certificates.view` permission, so without it pass the `id`, a UUID.

## Credential providers

A credential provider is an OAuth 2.0 or API-key provider that Agent Stream delegates credentials through. A provider stores no secret values: its `client_id_secret_ref`, `client_secret_secret_ref`, and `api_key_secret_ref` fields name secrets by `secret_id`, and the values live in [secrets](#secrets).

```sh
fabric agent-stream credential-providers list
fabric agent-stream credential-providers get <id>
fabric agent-stream credential-providers create --file provider.json
fabric agent-stream credential-providers update <id> --file provider.json
fabric agent-stream credential-providers delete <id>
```

`list` prints `NAME  ID  PROVIDER ID  TYPE`. `get`, `update`, and `delete` take the ID only, and a name answers `Credential provider not found`.

### Create a provider

```json
{
  "name": "Stripe",
  "provider_id": "stripe",
  "provider_type": "api_key",
  "api_key_secret_ref": "stripe-live"
}
```

| Field | Meaning |
| --- | --- |
| `name` | Human-readable name |
| `provider_id` | A machine name that goes into the OAuth callback path, `/oauth/callback/<provider-id>`. It can't change later |
| `provider_type` | `oauth2_authorization_code` (the default), `oauth2_client_credentials`, or `api_key` |
| `token_endpoint`, `client_id_secret_ref`, `client_secret_secret_ref` | Needed by both OAuth types |
| `authorization_endpoint` | Needed by `oauth2_authorization_code`. Agent Stream saves a provider without it, but its first consent then fails |
| `api_key_secret_ref` | Needed by `api_key` |

Each secret reference is a `secret_id` your token can reach.

### Change or delete a provider

`update` changes only the fields the document sets. `provider_id` and the tenant don't change here.

Agent Stream checks every secret reference the provider ends up with on each update, both the ones you send and the ones it keeps. So even a rename is refused with `Secret reference is not accessible` once one of them is out of your token's reach.

`delete` asks first, and Agent Stream does not check whether anything still uses the provider.

### Check a token endpoint

There is no dedicated command, so use `api`:

```sh
echo '{"provider_type": "oauth2_client_credentials", "token_endpoint": "https://oauth2.googleapis.com/token"}' \
  | fabric agent-stream api post /v1/credential-providers/validate --file -
```

```json
{
  "http_status": 404,
  "reachable": true,
  "token_endpoint": "https://oauth2.googleapis.com/token"
}
```

`reachable` says Agent Stream got an answer, and `http_status` is the status of that answer.

## Delegated credential grants

```sh
fabric agent-stream delegation-vault list
fabric agent-stream delegation-vault get <id>
fabric agent-stream delegation-vault revoke <id>
fabric agent-stream delegation-vault revoke-user sha256:<hex>
```

These work like [Agent Gateway delegated grants](../SECRETS_AND_CREDENTIALS.md#delegated-credential-grants), with the same table: `ID  AGENT DID  PROVIDER  EXPIRES  EXPIRED`. A grant's access and refresh tokens are never printed. Agent Stream answers with the grant's details only, and the CLI removes either token should one appear. With no grants, the table reads `No grants yet.`

The difference is that both revokes ask first. A revoke can't be undone.

| Command | The question | Table output |
| --- | --- | --- |
| `revoke <id>` | Names the grant | A confirmation line |
| `revoke-user <hash>` | Names how many grants the grant list shows for the hash | `Revoked N grants for user '<hash>'` |

Good to know:

- When the grant list shows no grants for the hash, `revoke-user` asks `The grant list shows no grants of user hash <hash> on <host>. Revoke anyway? [y/N]`.
- When the grant list can't be read, for example without `delegation_vault.view`, the question names every grant of the hash instead.
- With `--yes`, nothing is counted or asked.
- The revoke itself removes every grant the hash has when it runs. So the table reports the real number revoked, which can be 0, and `--output json` prints `{"revoked": N}`.
- An unknown grant ID answers `Delegation token not found`.

## How these commands behave

### Masked values

`secrets get`, and `secrets create` and `update` with `--output json`, print the value as `<hidden; pass --reveal to show>`, unless you pass `--reveal`, which prints a `warning:` line on standard error first. The CLI refuses any request body that still carries that mask, because it would be stored as the credential. For a certificate, which has no `--reveal`, the refusal says to remove the masked field to keep the stored key, or to put the real value in its place.

### Commands that ask first

`secrets delete`, `certificates delete`, `credential-providers delete`, `delegation-vault revoke`, and `delegation-vault revoke-user` ask on standard error, and go ahead only on `y` or `yes`, in any letter case.

- Pass `--yes` (or `-y`) to skip the question, for scripts.
- Answering anything else prints `Aborted. <What> '<id>' was not deleted.` (or `revoked`) and exits 0.
- `certificates delete`, `credential-providers delete`, and `delegation-vault revoke` read the target before they ask, to name it. When the read answers 404, the command stops without asking or changing anything, because the target doesn't exist or this login can't see it. `--yes` skips the read and sends the request anyway.
- Without a terminal and without `--yes`, the command refuses before it sends anything: `refusing to delete '<name>' without confirmation in a non-interactive session; pass --yes to skip the prompt`.

### Tenants

From a session login, `tenant_id` in a certificate or provider create document names the tenant that owns the new record. An access token limited to a tenant always uses its own tenant and refuses another. An appliance-wide access token refuses `tenant_id`. To move a record later, use [tenant ownership](IDENTITY_AND_ACCESS.md#tenant-ownership).

## Related

- [Identity and access](IDENTITY_AND_ACCESS.md): API keys, identities, and tenant ownership
- [Configuration](CONFIGURATION.md): integrations that read their URLs and keys from secrets
- [Secrets and credentials on Agent Gateway](../SECRETS_AND_CREDENTIALS.md): the shared behaviour this page builds on
