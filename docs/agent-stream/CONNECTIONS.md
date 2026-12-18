# Agent Stream connections

Record the appliances an Agent Stream connects to, the DIDComm mediators it talks through, and the connection points other appliances use to connect to it.

## Commands at a glance

| Command | What it does |
| --- | --- |
| [`connections list` / `get`](#trust-fabric-connections) | List Trust Fabric connections, or show one |
| [`connections create` / `update` / `delete`](#add-and-change-a-connection) | Record a peer, change its name or status, or delete it. `delete` asks first |
| [`mediators list` / `get`](#mediators) | List DIDComm mediators, or show one |
| [`mediators create` / `update` / `delete`](#add-a-mediator) | Add, change, or delete a mediator. `delete` asks first |
| [`connection-points list` / `get`](#connection-points) | List connection points, or show one |
| [`connection-points create` / `update` / `delete`](#create-a-connection-point) | Create an invitation, change it, or delete it. `delete` asks first |

All commands start with `fabric agent-stream`. A connection point needs a mediator and this Agent Stream's own connection record, so set things up in this order:

```text
connections list            mediators create            connection-points create
(find the "self" ID)  --->  (a reachable mediator)  --->  (gateway_id + mediator_id + secret)
```

## Trust Fabric connections

A Trust Fabric connection is the record of this Agent Stream, or of a peer it connects to. These are the records under `/v1/gateways`, not the saved connections of `fabric agent-stream config`.

```sh
fabric agent-stream connections list
fabric agent-stream connections get <id>
```

```text
NAME                  ID                                    TYPE    STATUS    UPDATED
partner-eu            329e6db9-24fd-4b9d-bd81-333c6b7e8f46  remote  disabled  2026-12-08T06:02:04.392099Z
This Gateway (Local)  8eb5d9a2-7a38-460c-b16f-e071e08145fb  self    active    2026-11-29T15:17:21.170514Z
```

Good to know:

- `TYPE` is `self` for this Agent Stream and `remote` for a peer.
- `STATUS` is `active`, `pending`, `awaiting-approval`, `disabled`, or `failed`. For a `remote` record stored as `active` or `failed`, `list` shows a status worked out from its connection points: `pending` until it connects, `active` once it does, and `failed` when it is unhealthy. `get` shows the stored status.
- `list --output json` prints every field Agent Stream sends, including `runtime_status`, the connection health that only the list answer may carry. `get` prints the stored record.
- `get` takes the ID only. A name is not looked up.
- Any signed-in user can read connections. An access token with its own scope list needs `gateways.view` on Agent Stream after v1.0.2. On v1.0.2 and earlier, any access token can read them.

### Add and change a connection

```sh
fabric agent-stream connections create --file peer.json
echo '{"status": "disabled"}' | fabric agent-stream connections update <id> --file -
fabric agent-stream connections delete <id>
```

```json
{"name": "Partner", "description": "EU partner", "did": "did:web:partner.example"}
```

| Command | On Agent Stream |
| --- | --- |
| `create` | The document carries `name`, `description`, and `did`, the peer's DID. The record is created with the type `remote`. Table output prints `Created connection, id: '<id>'` |
| `update` | Changes only `name`, `description`, and `status`, and ignores other fields, so the DID can't change. Any other status is refused, with the list of valid ones |
| `delete` | Asks first. Agent Stream refuses to delete the `self` record |

> [!WARNING]
> **Deleting a `remote` connection also deletes the connection points Agent Stream created for it**, and stops the listeners of all its connection points. The connection points a user created are kept.

The `delete` question is `Delete Trust Fabric connection '<name>' (<id>) on <host>? [y/N]`.

## Mediators

A mediator is the DIDComm relay Agent Stream talks to peers through.

```sh
fabric agent-stream mediators list
fabric agent-stream mediators get <id>
```

`list` prints `NAME  ID  STATUS  DID  DESCRIPTION`. With none, it reads `No mediators yet.` `get` and `--output json` print every field Agent Stream sends. `get` takes the ID only. Any signed-in user can read mediators. An access token with its own scope list needs `mediators.view` on Agent Stream after v1.0.2. On v1.0.2 and earlier, any access token can read them.

### Add a mediator

```sh
echo '{"name": "EU mediator", "description": "", "did": "did:web:mediator.example"}' \
  | fabric agent-stream mediators create --file -
```

The document carries `name`, `description`, `did`, the mediator's DID, and optionally `did_document`. Without `did_document`, Agent Stream resolves the DID itself. It checks the DID document before saving and refuses one it can't use:

| Problem | Agent Stream answers |
| --- | --- |
| The DID can't be resolved | `discovery DNS resolution failed: ...` |
| The DID document has no `#auth` service | `mediator DID document has no HTTPS authentication endpoint` |
| The `#auth` service's endpoint is `http://` | `plaintext mediator endpoint requires AS_ALLOW_INSECURE_LOCAL_MEDIATOR_TRANSPORT=true and an exact loopback host` |

<details>
<summary>A <code>did_document</code> Agent Stream accepts</summary>

```json
{
  "id": "did:web:mediator.example",
  "service": [
    {
      "id": "did:web:mediator.example#service",
      "type": "DIDCommMessaging",
      "serviceEndpoint": [
        {"uri": "https://mediator.example", "accept": ["didcomm/v2"], "routingKeys": []},
        {"uri": "wss://mediator.example/ws", "accept": ["didcomm/v2"], "routingKeys": []}
      ]
    },
    {
      "id": "did:web:mediator.example#auth",
      "type": "Authentication",
      "serviceEndpoint": "https://mediator.example/authenticate"
    }
  ]
}
```

</details>

Agent Stream also makes a new did:peer to talk to the mediator with, shown as `our_did`. Its keys are never in an answer.

### Change or delete a mediator

```sh
echo '{"status": "disabled"}' | fabric agent-stream mediators update <id> --file -
fabric agent-stream mediators delete <id>
```

`update` changes only `name`, `description`, `did`, and `status` (`active` or `disabled`), and ignores other fields. Agent Stream checks the DID document again before saving. A mediator created with a `did_document` keeps that document, since `update` ignores one, so a different `did` is refused with `mediator DID document id does not match the configured DID`. To move such a mediator to another DID, create a new one.

`delete` asks first: `Delete mediator '<name>' (<id>) on <host>? [y/N]`. Agent Stream stops the listeners of the connection points that use the mediator, but keeps those connection points.

## Connection points

A connection point is a DIDComm invitation that other appliances use to connect to this Agent Stream. Each one holds a secret that a peer must know to accept it.

```sh
fabric agent-stream connection-points list
fabric agent-stream connection-points get <id>
```

`list` prints `NAME  ID  CONNECTION  ENABLED  USES  EXPIRES`, where `EXPIRES` reads `never` for an invitation without an expiry. It lists the connection points users created, and leaves out the ones Agent Stream creates for a connection. With none, it reads `No connection points yet.` `get` takes the ID only.

### Create a connection point

```sh
fabric agent-stream connections list          # the "self" ID
fabric agent-stream mediators list            # the mediator ID
fabric agent-stream connection-points create --file invitation.json
```

```json
{
  "gateway_id": "<self-id>",
  "mediator_id": "<mediator-id>",
  "name": "EU partners",
  "description": "Invitation for EU partners",
  "secret": "<32 to 256 bytes>",
  "expiry_seconds": 86400
}
```

| Field | Meaning |
| --- | --- |
| `gateway_id` | The ID of this Agent Stream's own connection record, type `self` |
| `mediator_id` | The mediator the invitation goes through |
| `name`, `description` | Free text |
| `secret` | What a peer must know to accept the invitation. 32 to 256 bytes, or Agent Stream answers `Connection secret must contain 32-256 bytes` |
| `expiry_seconds` | Optional. How long the invitation lasts |
| `did_method` | Optional. `web` (the default), `peer`, or `webvh` |
| `integrations` | Optional. A list of `{integration_id, variables}`. `integration_id` and `integration_variables` are an older form of one integration |

Table output prints `Created connection point, id: '<id>'`. With `--output json` the answer is printed as Agent Stream sent it, so scripts read the ID from there.

> [!IMPORTANT]
> **Keep your own copy of the secret**, the one in the document you created the connection point with. Only the create answer carries it, and that one may show it encrypted when Agent Stream encrypts stored fields.

Agent Stream builds the invitation through the mediator, so a mediator it can't reach fails the create and saves nothing:

```text
error: Failed to create OOB invitation: Failed to build DIDComm client: discovery DNS resolution failed: ...
```

A connection point has its own identity, which the connection point manages. So Agent Stream refuses the [`identities`](IDENTITY_AND_ACCESS.md#change-an-identity) commands that would change it.

### Change or delete a connection point

```sh
echo '{"description": "EU partners", "enabled": true}' \
  | fabric agent-stream connection-points update <id> --file -
fabric agent-stream connection-points delete <id>
```

`update` changes only `name`, `description`, `enabled`, and the integration list, and ignores other fields. Agent Stream reads the integration list as `integration_integrations`, not as the `integrations` field `get` prints. So send only the fields you change, rather than editing `get` output.

`delete` asks first. Agent Stream stops the connection point's listener, then deletes it.

## Commands that ask first

`connections delete`, `mediators delete`, and `connection-points delete` ask on standard error, and go ahead only on `y` or `yes`, in any letter case.

- Pass `--yes` (or `-y`) to skip the question, for scripts.
- Answering anything else prints `Aborted. <What> '<id>' was not deleted.` and exits 0.
- Each command reads the record before it asks, to name it. When the read answers 404, the command stops without asking or changing anything, because the record doesn't exist or this login can't see it. `--yes` skips the read and sends the request anyway.
- Without a terminal and without `--yes`, the command refuses before it sends anything: `refusing to delete '<id>' without confirmation in a non-interactive session; pass --yes to skip the prompt`.

## Related

- [Identity and access](IDENTITY_AND_ACCESS.md): the identities connection points use, and tenant ownership of mediators
- [Configuration](CONFIGURATION.md): the integrations a connection point can trigger
- [Scripting and output](../SCRIPTING_AND_OUTPUT.md): calling the routes these commands leave out with `api`
