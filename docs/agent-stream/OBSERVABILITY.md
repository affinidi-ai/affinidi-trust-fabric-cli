# Agent Stream observability

Read an Agent Stream's audit log, manage its metrics export, scrape its metrics, and download or trim its log files.

## Commands at a glance

| Command | What it does |
| --- | --- |
| [`audit list`](#read-the-audit-log) | List audit events, newest first, with filters |
| [`metrics config show` / `set`](#update-the-metrics-configuration) | Read or replace the metrics configuration |
| [`metrics scrape`](#scrape-metrics) | Fetch the Prometheus exposition |
| [`metrics test-endpoint <url>`](#test-an-otlp-endpoint) | Check whether Agent Stream can reach an OTLP endpoint |
| [`metrics truncate --yes`](#delete-old-metrics) | Delete stored metrics older than the retention period |
| [`logs download`](#download-logs) | Download every log file as one ZIP archive |
| [`logs truncate --yes`](#delete-rotated-log-files) | Delete every rotated log file |

All commands start with `fabric agent-stream`. Metrics and logs work like the Agent Gateway ones in [Observability](../OBSERVABILITY.md), so this page covers only what is different on Agent Stream. The audit log has its own filters, and Agent Stream has no payments or `metrics status`.

## Audit log

### Read the audit log

```sh
fabric agent-stream audit list --limit 50
fabric agent-stream audit list --all --output json > audit.json
```

`audit list` prints one page of events, newest first:

```text
TIMESTAMP                         EVENT                SURFACE      DECISION  DETAIL
2026-12-08T05:58:19.807609+00:00  user_tokens_revoked  -            -         0 tokens revoked
2026-12-08T05:55:25.377215+00:00  policy_decision      billing-llm  allow     -
```

The log records delegation consent and tokens, policy decisions, and changes to the audit settings. It does not record other admin API calls, except revoking delegation tokens. Policy decisions are recorded only while the appliance settings `audit_enabled` and `audit_categories.policies` are both on. See [Appliance settings](CONFIGURATION.md#appliance-settings).

| Flag | Meaning |
| --- | --- |
| `--limit` | Events per page. Defaults to 100, and Agent Stream clamps it to 1 to 500 |
| `--page` | Page to read, counting from 1 |
| `--all` | Read every page instead of one. Can't be used with `--page` |
| `--reveal` | Print the full `vp_jwt` of each event instead of a placeholder |

`--output json` prints `{events, category_counts, total, page, page_size, total_pages}`. Each event carries `event`, its time, and `via_fabric`. The time is `timestamp` on Agent Stream v1.0.2 and earlier, and `occurred_at` after it. Agent Stream after v1.0.2 also gives each event an `event_id`, except events stored before it did. Fields that are not set are left out, for example `detail` and `user_identity_hash`. With `--all`, the per-page counters are dropped and `total` is kept.

> [!NOTE]
> An empty result can also mean Agent Stream couldn't read its log.

### Filter audit events

```sh
fabric agent-stream audit list --category policy_decision,token_revoked
fabric agent-stream audit list --scope pipe --decision deny
fabric agent-stream audit list --flow access_point --limit 20
fabric agent-stream audit list --filter billing --limit 50 --page 2
```

| Flag | Keeps |
| --- | --- |
| `--category` | Events of these comma-separated categories, for example `policy_decision,consent_granted,token_injected,token_revoked` |
| `--filter` | Events whose whole JSON contains this text, ignoring case. Field names and the base64 body of an embedded JWT match too |
| `--flow` | Policy decisions from one request flow |
| `--scope` | Policy decisions at one scope |
| `--decision` | Policy decisions with one outcome |

`--flow`, `--scope`, and `--decision` keep policy decisions only, and drop every other event.

| `--flow` | Requests |
| --- | --- |
| `access_point` | Arriving at a Surface's Access Point |
| `transit_point` | Going out through a Transit Point. Agent Stream does not record these yet, so this finds nothing |
| `fabric` | Checked by the appliance-wide `appliance` policy, or by the policy of a Trust Fabric connection |

| `--scope` | The policy |
| --- | --- |
| `pipe` | An LLM Surface's policy, or the appliance-wide policy for LLM Surfaces |
| `ide` | An IDE Surface's policy, an IDE member's model policy, or the appliance-wide policy for IDE Surfaces |
| `gateway` | The appliance-wide `appliance` policy, or the policy of a Trust Fabric connection |
| `surface` | A fabric surface's policy |

| `--decision` | Outcome |
| --- | --- |
| `allow` | The policy allowed the request |
| `deny` | The policy denied the request. A monitor-only appliance-wide policy records a deny but lets the request through |
| `error` | The policy could not decide, so the request was denied. A monitor-only appliance-wide policy records an error but lets the request through |
| `missing_engine` | Policy enforcement is on, but Agent Stream had no compiled policy to run, so the request was denied |

`deny` leaves out `error` and `missing_engine`, so check those separately when you look for refused requests.

## Metrics

### Update the metrics configuration

```sh
fabric agent-stream metrics config show --output json > metrics.json
# edit metrics.json
fabric agent-stream metrics config set --file metrics.json
```

The document has the sections `opentelemetry`, `cloudwatch`, `advanced`, and `retention`. This works like [Update the metrics configuration on Agent Gateway](../OBSERVABILITY.md#update-the-metrics-configuration): `set` replaces the whole document, so the CLI compares it with the live configuration first and refuses one that would drop a stored setting:

```text
error: this document drops 1 setting(s) Agent Stream currently stores: retention. A metrics update replaces the whole document, so each one would be removed and the live exporter reconfigured without it. Add them, or re-run with --force
```

On success it prints the `message` Agent Stream returns, such as `Metrics configuration updated and applied immediately.` Agent Stream reports success once the file is saved, even if applying it to the running collector failed, so read the message.

On Agent Stream:

- `show` leaves out the ID of the secret that holds the collector credential, `opentelemetry.auth.secret_id`. An `opentelemetry.auth` without `secret_id`, as `show` prints it, keeps the stored secret.
- Sending the collector credential from another secret, or to another endpoint, needs the `secrets.view` permission.
- While `opentelemetry.enabled` is `true`, a new export endpoint must resolve to a public address. With export off, any endpoint is saved.
- An access token bound to a tenant can't change this configuration.
- The document can also set `opentelemetry.instance_id`, which is exported as `service.instance.id`.

### Scrape metrics

```sh
fabric agent-stream metrics scrape | head
fabric agent-stream metrics scrape --output-file metrics.txt
```

This works like [Scrape metrics on Agent Gateway](../OBSERVABILITY.md#scrape-metrics), with the same `--username`, `--password`, and `--output-file`. When Agent Stream has Prometheus authentication on, the user is `prometheus_auth_username` in its appliance settings.

Good to know:

- On standard output, control characters are removed from the exposition. A file named with `--output-file` gets it exactly as sent, and the CLI prints `note: wrote <n> bytes to <file>`.
- The CLI reads the same `FABRIC_METRICS_USERNAME` and `FABRIC_METRICS_PASSWORD` for every product, so a password exported for another appliance is sent to this Agent Stream too.

### Test an OTLP endpoint

```sh
fabric agent-stream metrics test-endpoint https://<your-collector>:4318
```

A collector that accepts the connection answers:

```json
{
  "message": "Reached the collector at <your-collector>:4318. This checks that it accepts connections, not that it speaks OTLP.",
  "success": true
}
```

Agent Stream only opens a TCP connection, with a 5-second timeout, and sends no telemetry. A connection that fails is reported once the 5 seconds have passed, as `Could not reach the collector at <host>:<port>.`, and the command exits non-zero.

Agent Stream refuses:

- A scheme other than `http` or `https`: `Endpoint must be an http:// or https:// URL with a host`.
- An address that is not public, unless it is the endpoint the saved metrics configuration exports to while export is on: `OpenTelemetry endpoint must resolve to a public collector address; private, loopback, link-local and cloud metadata targets are refused`. A host name that doesn't resolve gets the same refusal at once. The saved export endpoint skips this check, so when its host doesn't resolve, the answer is `Could not reach the collector` after the 5 seconds.

### Delete old metrics

```sh
fabric agent-stream metrics truncate --yes
```

`truncate` removes connection records and rule validation events older than the `metrics_retention_minutes` appliance setting that Agent Stream **started with**. A change to that setting counts only after a restart.

> [!CAUTION]
> **Deleted metrics can't be recovered, and there is no prompt.** Without `--yes`, the command refuses: `error: pass --yes to confirm truncating stored metrics; this cannot be undone`.

## Logs

### Download logs

```sh
fabric agent-stream logs download --output-file "agent-stream-logs-$(date +%F).zip"
```

This works like [Download logs on Agent Gateway](../OBSERVABILITY.md#download-logs): `--output-file` defaults to `logs.zip`, an existing file there is overwritten without asking, and `-` writes to standard output. It needs the `logs.view` permission.

On Agent Stream, there is no overall time limit. The download stops only if Agent Stream sends nothing for 120 seconds.

### Delete rotated log files

```sh
fabric agent-stream logs truncate --yes
```

Agent Stream keeps `agent-stream.log` and removes the other `agent-stream*.log*` files. It needs the `settings.edit` permission.

> [!CAUTION]
> **This can't be undone, and there is no prompt.** Without `--yes`, the command refuses: `error: pass --yes to confirm deleting every rotated log file; this cannot be undone`. Download the logs first if you may need them.

## Related

- [Configuration](CONFIGURATION.md): the audit and metrics appliance settings
- [Governance and drift](GOVERNANCE_AND_DRIFT.md): what policy decisions mean for a Surface
- [Observability on Agent Gateway](../OBSERVABILITY.md): the shared behaviour this page builds on
