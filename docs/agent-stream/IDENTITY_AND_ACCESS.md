# Agent Stream identity and access

Manage the users of an Agent Stream, its did:webvh identities, the API keys its Surfaces accept, who owns each resource, the JWT verification strategies, and the Rego policies it enforces.

## Commands at a glance

| Command | What it does |
| --- | --- |
| [`users list` / `get`](#read-users) | List users, or show one |
| [`users update <user-id> --file <json>`](#update-a-user) | Change a user's role, status, or profile |
| [`users delete <user-id>`](#delete-a-user) | Delete a user, after a question |
| [`identities list` / `get` / `history`](#read-identities) | List identities, show one, or show its history |
| [`identities create`](#create-an-identity) | Create a did:webvh identity |
| [`identities update` / `rotate-keys` / `transfer` / `deactivate`](#change-an-identity) | Change an identity. The last three ask first |
| [`identities trust-policy get` / `set`](#change-an-identity) | Read or write an identity's trust-score policy |
| [`api-keys list` / `get`](#read-api-keys) | List API keys, or show one key's metadata |
| [`api-keys create <surface-id>`](#create-an-api-key) | Create an API key for a Surface |
| [`api-keys revoke` / `rotate` / `delete <key-id>`](#revoke-rotate-or-delete-an-api-key) | Revoke, rotate, or delete a key, after a question |
| [`tenant-ownership impact` / `set`](#tenant-ownership) | See what a move would cross, then assign or clear a tenant |
| [`jwt-verification-strategies ...`](#jwt-verification-strategies) | Manage JWT verification strategies and check a JWKS URI |
| [`policies list` / `get` / `versions` / `impact`](#read-policies) | Read Rego policy definitions and what uses them |
| [`policies create` / `update` / `delete`](#create-a-policy) | Create, replace, or delete a policy definition |

All commands start with `fabric agent-stream`. These groups work like the Agent Gateway ones in [Identity and access](../IDENTITY_AND_ACCESS.md), so this page links there and covers only what is different on Agent Stream. The biggest difference: every command that deletes, revokes, rotates, transfers, or deactivates something asks first. See [Commands that ask first](#commands-that-ask-first).

## Users

Agent Stream has no route to create a user, so there is no `users create`. Users read and update the same way as on [Agent Gateway](../IDENTITY_AND_ACCESS.md#users).

### Read users

```sh
fabric agent-stream users list
fabric agent-stream users get <user-id>
```

`list` prints `USERNAME  ID  ROLE  STATUS  EMAIL  NAME  LAST LOGIN`. `NAME` is the first and last name joined, and `LAST LOGIN` is when the user last signed in, both `-` when unset. `--output json` prints the users as Agent Stream returns them. Pass the ID that `list` prints, not the username. `users get integrations` returns the integration assignments, not a user, because `integrations` is a separate route.

### Update a user

```sh
echo '{"status": "approved"}' | fabric agent-stream users update <user-id> --file -
```

The document carries any of `role`, `status`, `first_name`, `last_name`, `email`, `department`, and `job_title`. Fields it leaves out keep their values.

Good to know:

- `role` is `administrator`, `poweruser`, or `user`, and `status` is `new`, `approved`, or `disabled`. Only an administrator can change either.
- Changing a user's role, or moving them out of `approved`, ends their active sessions.
- The ID `integrations` is refused before anything is sent. To rewrite the assignments on purpose, use `fabric agent-stream api put /v1/users/integrations --file <file>`.

### Delete a user

```sh
fabric agent-stream users delete <user-id>
fabric agent-stream users delete <user-id> --yes
```

The command asks first. The user's access tokens are revoked, and their active sessions end.

| The user signs in with | What Agent Stream does | Table output | `--output json` `outcome` |
| --- | --- | --- | --- |
| A passkey or a session login | Removes the user | `Deleted user, id: '<id>'` | `removed` |
| An OpenID or SAML provider | Keeps the record, disabled, and refuses their sign-ins through that provider | `Disabled user, id: '<id>'` | `kept` |

The outcome needs Agent Stream after v1.0.2. On v1.0.2 and earlier, Agent Stream sends no outcome, so table output always reads `Deleted user, id: '<id>'`, even for a user whose record it kept, and `--output json` prints `null`.

Agent Stream refuses to delete an administrator or your own account, with `Cannot delete own account` for the second.

## Identities

Identities are did:webvh identities. The commands are the same as for [Agent Gateway identities](../IDENTITY_AND_ACCESS.md#identities), with these differences.

### Read identities

```sh
fabric agent-stream identities list
fabric agent-stream identities get <id>
fabric agent-stream identities history <id> --output json
```

`list` prints `DID  ID  VERSION  ACTIVE  UPDATED`. `history` prints each version, with the `version_id` a transfer proof signs.

Good to know:

- `get` carries the public key only. Agent Stream never returns the private key, so there is no `--reveal`.
- Pass the identity's UUID, as `list` prints it, not its DID.

### Create an identity

```sh
fabric agent-stream identities create
echo '{"did_path": "agents/billing"}' | fabric agent-stream identities create --file -
```

Without `--file`, Agent Stream generates an Ed25519 key pair and uses the DID path `agents/<uuid>`. To choose the path or bring your own keys, send `{did_path?, metadata?, key_pair?}`. A key pair goes under `key_pair` as JWKs, not PEM. The CLI refuses an unwrapped key pair and prints the document to send instead, because Agent Stream would ignore it and install a key pair of its own.

### Change an identity

```sh
fabric agent-stream identities update <id> --file identity-update.json
fabric agent-stream identities rotate-keys <id>
fabric agent-stream identities transfer <id> --file transfer.json
fabric agent-stream identities deactivate <id>
fabric agent-stream identities trust-policy get <id> --output json > trust-policy.json
fabric agent-stream identities trust-policy set <id> --file trust-policy.json
```

| Command | On Agent Stream |
| --- | --- |
| `update` | The document must wrap the new DID document as `{"did_document": {...}}`. Agent Stream answers a bare one with a 422 naming `did_document` |
| `rotate-keys` | Asks first. The answer carries `new_public_key`, and the identity's version goes up by one |
| `transfer` | Asks first. The question names the document's `new_controller`, so the CLI reads the file before it asks |
| `deactivate` | Asks first. The record is kept and stays readable, with `ACTIVE` set to `no` |
| `trust-policy set` | Takes the document that `trust-policy get --output json` prints, with the policy under `config`. A bare policy is refused and never sent. Agent Stream stores this policy and returns it, but does not enforce it on requests. It is unrelated to [`policies`](#policies) |

The transfer document is `{new_controller, current_owner_authorization, new_owner_authorization?, new_ownership_proof?, transfer_reason?}`, and `new_controller` must be a DID. `current_owner_authorization` is a compact JWS (alg `EdDSA`, with a `kid` naming a verification method of this DID). Its payload carries an `iat` at most 5 minutes old and the challenge `transfer-ownership:<did>:<version-id>:<new-controller>`. The `<version-id>` is the latest `version_id` from `history`. When Agent Stream rejects the proof, the CLI says that it rejected `current_owner_authorization`, not your token, and how to check whether an earlier transfer went through.

> [!NOTE]
> **A connection point's identity is read-only here.** Its connection point manages it, so Agent Stream answers 409 to `update`, `rotate-keys`, `transfer`, `deactivate`, and `trust-policy set` on it. A deactivated identity can't be updated, rotated, transferred, or deactivated again: `update` answers `Cannot update inactive identity`.

## API keys

An API key belongs to a Surface. Pass the Surface's ID, not its name.

### Read API keys

```sh
fabric agent-stream api-keys list
fabric agent-stream api-keys list --agent-id <surface-id>
fabric agent-stream api-keys get <key-id>
```

`list` prints `KEY ID  SURFACE  CLIENT ID  STATUS  CREATED`, for every Surface or, with `--agent-id`, for one. `get` prints the key's metadata: its Surface, `client_id`, labels, `issuer`, and `status`. The secret is never returned. With no keys, the table reads `No API keys yet.`, or `No matching API keys.` with `--agent-id`.

### Create an API key

```sh
KEY=$(fabric agent-stream api-keys create <surface-id> --client-id billing --label team=ops)
fabric agent-stream api-keys create <surface-id> --file api-key.json
```

The secret is printed once, alone on standard output, so `$(...)` captures only the secret. A result block goes to standard error: `Created API key, name: '<client-id>'`, then `  id: '<key-id>'`, `  expires:` when the answer gives one, and `  secret:` (see [Capture a new ID or secret](../SCRIPTING_AND_OUTPUT.md#capture-a-new-id-or-secret)). `--output json` prints the whole answer, secret included, and one `note:` about the secret on standard error. Agent Stream keeps only a hash of the secret.

A key made with flags never expires. To give it a lifetime, use a `--file` document with `expires_in_seconds`:

```json
{"client_id": "billing", "labels": {"team": "ops"}, "expires_in_seconds": 2592000}
```

The answer then carries `expires_at`. A key can't be edited afterwards, so to change its `client_id`, labels, or lifetime, create a new key and revoke or delete the old one.

### Revoke, rotate, or delete an API key

```sh
fabric agent-stream api-keys revoke <key-id> --actor ops-team
SECRET=$(fabric agent-stream api-keys rotate <key-id> --yes)
fabric agent-stream api-keys delete <key-id> --yes
```

| Command | On Agent Stream |
| --- | --- |
| `revoke` | Agent Stream stops accepting the key. `list` keeps showing it as `revoked` |
| `rotate` | Revokes the key and issues a **new key with a new ID** and secret, with the same `client_id`, labels, and lifetime. The old ID stays in `list` as `revoked`, and the new key's `rotated_from` names it |
| `delete` | Removes the key and its record, so it no longer shows in `list` |

Each one asks first, naming the key by its `client_id`:

```text
Revoke API key 'billing' (askey_96f6...) on https://stream.example.com of Surface billing-agent? [y/N]
```

Good to know:

- `rotate` prints the new secret the way `create` does, and its result block, starting `Rotated API key`, has the **new** key's ID on the `id:` line.
- A revoked key can't be rotated, so create a new key instead.
- `--actor` is free text, `api` by default, and is not checked against the signed-in user. On `revoke`, Agent Stream only writes it to its own log. On `rotate`, it is stored as the new key's `issuer.actor`.
- `--agent-id` names the Surface and skips looking the key up, as on [Agent Gateway](../IDENTITY_AND_ACCESS.md#how-api-keys-are-addressed).

## Tenant ownership

```sh
fabric agent-stream tenant-ownership impact secrets <id>
fabric agent-stream tenant-ownership set jwt-verification-strategies <id> --tenant acme
fabric agent-stream tenant-ownership set jwt-verification-strategies <id> --clear
```

This works like [Agent Gateway tenant ownership](../IDENTITY_AND_ACCESS.md#tenant-ownership): `impact` shows the resource's tenant, whether it is system-owned (`immutable`), and its `incoming` and `outgoing` references. `set` applies at once, with no question. Pass exactly one of `--tenant` or `--clear`. Both print JSON with `previous_tenant_id` and `tenant_id`.

The differences are in the kinds and the tenant format:

- The kinds are `secrets`, `certificates`, `pipes`, `gateways`, `mediators`, `integrations`, `policy-definitions`, `pipe-templates`, `credential-providers`, `jwt-verification-strategies`, `oauth-identifiers`, `prompts`, `members`, and `teams`.
- A Surface ID goes with `pipes`, and a policy ID with `policy-definitions`.
- API keys and connection points take their owner from their parent, so they are not offered at all.
- `--tenant` is 1 to 128 letters, digits, `.`, `_`, `:`, or `-`. Agent Stream refuses other characters with `tenant id contains unsupported characters`.
- The ID is sent as given. Names are not looked up. For a secret, pass the UUID in the `ID` column of `secrets list`, not its `SECRET ID`.

When a move would make a reference cross tenants, for example a secret that a Surface in no tenant still uses, the error ends with `tenant_ownership_conflict` and tells you to run `impact`.

## JWT verification strategies

```sh
fabric agent-stream jwt-verification-strategies list
fabric agent-stream jwt-verification-strategies get <id>
fabric agent-stream jwt-verification-strategies create --file strategy.json
fabric agent-stream jwt-verification-strategies update <id> --file strategy.json
fabric agent-stream jwt-verification-strategies delete <id>
fabric agent-stream jwt-verification-strategies validate-jwks-uri https://idp.example.com/.well-known/jwks.json
```

These work like [Agent Gateway JWT verification strategies](../IDENTITY_AND_ACCESS.md#jwt-verification-strategies), with the same document and [`jwks_source` shapes](../IDENTITY_AND_ACCESS.md#jwks-sources). `list` prints `NAME  ID  ISSUER  UPDATED`, and `validate-jwks-uri` prints `valid` and `key_count`.

On Agent Stream:

- `delete` asks first.
- `get`, `update`, and `delete` take the ID only. A name answers `Strategy '<name>' not found`.

## Policies

`policies` manages the Rego policy definitions Agent Stream enforces on Surfaces and on the whole appliance.

### Read policies

```sh
fabric agent-stream policies list
fabric agent-stream policies get block-pii --output json
fabric agent-stream policies versions block-pii
fabric agent-stream policies impact block-pii
```

| Command | Prints |
| --- | --- |
| `list` | `NAME  ID  DESCRIPTION  ENABLED  VERSION  UPDATED` |
| `get` | The definition, with the Rego source as a string in `policy` |
| `versions` | `VERSION  HASH  CREATED  BY  NOTE`, newest first |
| `impact` | How many LLM and IDE Surfaces (`pipes`), fabric surfaces (`surfaces`), and Trust Fabric connections (`gateways`) use the policy, whether it is enforced appliance-wide (`globally_enforced`, `global_types`), and the `total` |

### Create a policy

```sh
fabric agent-stream policies create --id block-pii --name "Block PII" \
  --description "Stop personal data" --policy-type llm --policy-file block-pii.rego
```

| Flag | Meaning |
| --- | --- |
| `--id` | ID for the new policy, used by other commands |
| `--name` | Human-readable name |
| `--description` | What the policy is for. Defaults to empty |
| `--policy-type` | `appliance` (the whole Agent Stream, checked before any Surface policy), `llm` (LLM Surfaces), or `ide` (IDE Surfaces). It can't change later |
| `--policy-file` | File holding the Rego source, not JSON |

The Rego must declare the package of its type: `package agentstream.policy` for `appliance`, `package llm.policy` for `llm`, or `package ide.policy` for `ide`. Agent Stream refuses a Rego that declares any other package, for example ``llm policy must declare `package llm.policy`, but the Rego declares `package other.policy` ``. The new policy is enabled as soon as it is created.

### Replace a policy

```sh
fabric agent-stream policies get block-pii --output json > block-pii.json
# edit block-pii.json, including the Rego in "policy"
fabric agent-stream policies update block-pii --file block-pii.json
```

The document replaces the stored definition, and each update adds a version to `versions`. Its `id` must match, and a changed `policy_type` is refused with `A policy's type cannot be changed after creation`. Editing a policy that is enforced appliance-wide also needs the `policies.publish` permission.

### Delete a policy

```sh
fabric agent-stream policies impact block-pii
fabric agent-stream policies delete block-pii
```

`delete` asks first, then deletes the policy and every saved version, so none can be restored.

> [!CAUTION]
> **Agent Stream does not check whether anything still uses the policy.** A Surface that enforces a deleted policy refuses its requests. A deleted appliance-wide policy makes Agent Stream refuse every request of that policy type, on every Surface. Run `impact` first.

## Commands that ask first

On this page, these commands ask on standard error before they act, and go ahead only on `y` or `yes`, in any letter case:

| Command | The question |
| --- | --- |
| `users delete` | `Delete user '<username>' (<id>) on <host>? [y/N]` |
| `identities rotate-keys`, `transfer`, `deactivate` | See [Identities that ask first](TEAMS.md#identities-that-ask-first) |
| `api-keys revoke`, `rotate`, `delete` | `Revoke API key '<client-id>' (<key-id>) on <host> of Surface <surface>? [y/N]`, with the command's own verb. `rotate` adds `Its current secret will stop working immediately.` |
| `jwt-verification-strategies delete` | `Delete JWT verification strategy '<name>' (<id>) on <host>? [y/N]` |
| `policies delete` | `Delete policy '<name>' (<id>) on <host>? [y/N]` |

Good to know:

- Pass `--yes` (or `-y`) to skip the question, for scripts.
- Answering anything else prints `Aborted. <What> '<id>' was not deleted.` (or revoked, rotated, and so on) and exits 0.
- `api-keys`, `jwt-verification-strategies delete`, and `policies delete` read the target before they ask, to name it. When the read answers 404, the command stops without asking or changing anything, because the target doesn't exist or this login can't see it. `--yes` skips the read and sends the request anyway.
- Without a terminal and without `--yes`, the command refuses before it sends anything: `refusing to delete '<id>' without confirmation in a non-interactive session; pass --yes to skip the prompt`.

## Related

- [Quickstart](QUICKSTART.md): create a Surface and its first API key
- [Members and teams](TEAMS.md): the callers usage and limits are counted against
- [Secrets and credentials](SECRETS_AND_CREDENTIALS.md): secrets, certificates, and delegated grants
- [Identity and access on Agent Gateway](../IDENTITY_AND_ACCESS.md): the shared behaviour this page builds on
