# Testing

Two test layers, what belongs in each, and how to run them.

[`CONTRIBUTING.md`](../../CONTRIBUTING.md) states the requirement: every change needs
tests, and the gateway is never mocked: tests run against a local HTTP server. This page says which layer to put a test in and
which helpers to reuse.

## Layers

| Layer | Lives in | Covers | Needs |
| --- | --- | --- | --- |
| Unit | `#[cfg(test)] mod tests` inline in each file under [`src/`](../../src/), or in `<module>/tests.rs` for a large module | A function, a type, or a whole command run through `dispatch_with` against a local scripted server | Nothing |
| Integration | [`tests/`](../../tests/) | The built `fabric` binary as a user runs it: arguments, environment, standard output, standard error, and exit status | Nothing beyond `cargo test`, which builds the binary |

The crate is a binary with no library target, so unit tests compile into the binary's
test target, and integration tests reach the CLI only by running it.

At the time of writing there are about 860 unit tests and 73 integration tests.
`commands.rs` holds most of the unit tests, in several modules: `tests`,
`gateway_config_tests`, `secrets_certs_tests`, `identity_access_tests`, and
`observability_tests`.

## Choosing a layer

| The change is | Test it as |
| --- | --- |
| A pure function: a parser, a patch builder, a validator, a formatter | Unit, in the same file |
| A command's requests: method, path, body, and the order of calls | Unit, through `dispatch_with` or the handler, against a scripted server |
| How the client treats a response: errors, redaction, timeouts, redirects | Unit, in `client.rs`, against a local server |
| Which connection, host, or token a command uses | Unit, with an in-memory credential store |
| What a user sees on standard output or standard error | Integration |
| Behaviour that depends on the environment, `main.rs`, or the exit status | Integration |
| Help text | Unit, rendering the help from `Cli::command()` |

Assert values, not the absence of an error. Cover the refused case as well as the
accepted one. When a command must send nothing, assert that the server recorded no
request, or only the lookups you expect.

## Unit tests

Inline, in the module they cover, unless the module is large: then its tests may sit
in `<module>/tests.rs`, declared from the module under `#[cfg(test)]`, as
[`integration_masking`](../../src/integration_masking/tests.rs) does.

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_feature_by_key_and_alias() { /* … */ }
}
```

Async tests use `#[tokio::test]`.

### Local servers instead of mocks

The gateway is never mocked. A test that needs a gateway starts a real HTTP server on
`127.0.0.1:0`, points a `GatewayClient` or a saved connection at it, and asserts on what
the server received. Each test module defines the servers it needs; copy the closest one
rather than inventing a new shape.

| Helper | Where | Behaviour |
| --- | --- | --- |
| `one_shot_server` | `client.rs`, and the `tests` and `gateway_config_tests` modules of `commands.rs` | Answers the first request with a given status line (and, in `commands.rs`, a body), then stops. Returns the base URL. The `gateway_config_tests` version also returns a receiver carrying the request line, so a test can assert the method and path. The `tests` version answers a request for the public permission list with a 404 without using up its one answer. Only a build with the `agent-stream` feature sends that request, to ask the host which product it is, and it then reads "unknown" and carries on. |
| `scripted_server` | `gateway_config_tests` in `commands.rs` | Answers successive connections from a list of `(status line, body)` pairs and records each whole request, headers and body. A request beyond the script is recorded and answered with `UNSCRIPTED`, a `418`, so an unexpected call shows up in the recording rather than failing silently. |
| `scripted_server` | `secrets_certs_tests` in `commands.rs` | The same idea, recording request lines in an `Arc<Mutex<Vec<String>>>`. Used where a name lookup's list call and the call that follows must both be seen. |
| `scripted_agent_stream` | `agent_stream/test_support.rs` (feature `agent-stream` only) | Answers each request with the route whose method and path it starts with, and `404` to any other, and records each whole request, headers and body. Routes that share a method and path answer in turn, and the last one repeats, so a test can show a surface changing between two reads. `start_lines` gives the recorded request lines and `request_body` the body of one. `stream_args` parses a command line, and `run_stream` runs one against any `Config` and credential store, such as the one saved connection `saved_login` gives. `sends_bearer` tells whether a request carried a given bearer token, and `json_file` writes a temporary JSON file for `--file`. Used with `MemoryCredentials`, or `UnusedKeyring` to prove a command never touches the keyring. |
| `scripted_agent_stream_in_order` | `agent_stream/test_support.rs` (feature `agent-stream` only) | Like `scripted_agent_stream`, but each route answers once and is then used up, so a request beyond its routes gets `404` rather than the last answer again. For commands that poll, such as `drift run --wait`. |
| `capturing_server`, `echoing_server`, `dripping_server`, `silent_server` | `client.rs` | Capture the request head; echo the request's `Authorization` header back in the body (for redaction tests); send one byte at a time; or never answer (the last two for timeout tests) |

The scripted servers answer with `connection: close`, so every request arrives on a new
connection and is recorded in order.

To run a whole command, call `dispatch_with` with a `Config` pointing at the server and a
test credential store. The `dispatched_requests` helper in `gateway_config_tests` does
exactly that and returns the request lines.

A build with the `agent-stream` Cargo feature sometimes sends
`GET /api/v1/permissions/public` first, to ask the host which product it is. A build
without the feature never sends it. The request goes out before:

- a command or `whoami` given `--host` or `FABRIC_HOST`, unless its token starts with
  the other product's prefix, which is refused without a request;
- a command or `whoami` on a saved connection given `--token` or `FABRIC_TOKEN` with a
  token that has neither product's prefix, such as a browser session token;
- every `login`, `--pat` included, unless it was given a token that starts with the
  other product's prefix.

A test that runs in both builds and sends a gateway command to a typed host counts that
request with `GATEWAY_PROBES` (1 with the feature, 0 without) and scripts its answer with
`after_gateway_probe`, both in the `tests` module of `commands.rs`. A test that scripts
an answer the build without the feature never asks for, or asserts that a command was
stopped, only holds with the feature, so it goes in a module marked
`#[cfg(feature = "agent-stream")]`, such as `with_the_agent_stream_feature` in the
`tests` module of `commands.rs`. A test of what the build without the feature sends goes
in a module marked `#[cfg(not(feature = "agent-stream"))]`, such as
`without_the_agent_stream_feature` beside it. The rules themselves are tested in both
builds, because the tests in `product.rs` call `stop_if_other_product` directly and not
through `check_product`, which does nothing without the feature.

The answer is only remembered inside `product::remembering_probes`, which the
interactive shell opens and no other code does, so tests never share an answer. A test
of the remembering itself wraps its calls in `remembering_probes`.

### Credential stores in tests

A unit test must never read or write the OS keyring. `CredentialStore` is a trait, and
`dispatch_with` takes `&impl CredentialStore`, so tests pass an in-memory implementation
instead of `OsCredentialStore`.

| Store | Where | Behaviour |
| --- | --- | --- |
| `MemoryCredentials` | `config.rs` tests, `tests` in `commands.rs`, `agent_stream/test_support.rs` | A `HashMap` behind a `Mutex`. Bound hosts work through the trait's default methods. |
| `MemoryStore` | `credentials.rs` tests | The same, for the trait's own tests |
| `NoCredentials` | `gateway_config_tests` in `commands.rs` | Holds nothing, and every write fails. For commands that pass `--token`. |
| `UnreachableKeyring` | `tests` in `commands.rs` | Panics on any use, for commands given both a host and a token, which must never open the credential store |
| `UnwritableCredentials` | `tests` in `commands.rs` | Wraps `MemoryCredentials`, but `set_token` fails, for the path where a bound host cannot be recorded |
| `FailingKeyring` | `tests` in `commands.rs` | Every call fails with a chosen keyring error and is counted: one that refuses, on every system, and one that can't be reached, on macOS and Linux. For `remove_connection`: an unknown name must not open the keyring, the bound host must stay while the token does, a refused delete keeps the profile (also when only the bound host fails, after the token is gone), and an unreachable keyring keeps it for `logout` and removes it for `config remove` |
| `UnusedKeyring` | `agent_stream/test_support.rs` | Every call fails, on every system, for an Agent Stream command given both a host and a token, which must never touch the credential store |
| `NoKeyring` | `agent_stream/test_support.rs`, on macOS and Linux | Every call fails as the keyring does where none can be reached: a Linux machine with no D-Bus session, or a Mac with no default keychain. For the hint that case adds, `config remove` removing the profile, and `logout` sending nothing and keeping it. No keyring error counts as unreachable on Windows, so the store and its tests are compiled on macOS and Linux alone. |
| `FailingCredentials` | `config.rs` tests | Writes fail, for legacy token migration |
| `NoSecretService` | `config.rs` tests, Linux only | Every call fails as the Secret Service client does with no D-Bus session, for the migration hint |

The one test that does use the real keyring, `os_keyring_round_trip` in
`credentials.rs`, is marked `#[ignore]` so it never runs by default.

### Environment variables

Some code reads process-wide environment variables, such as the Prometheus credentials
and the `FABRIC_*` variables clap reads at parse time. A test that reads or changes one
takes the lock that guards it first, so tests do not race each other:

| Lock | Where | Guards |
| --- | --- | --- |
| `PROCESS_ENV_LOCK` | `commands.rs`, used by `observability_tests` | `FABRIC_METRICS_USERNAME` and `FABRIC_METRICS_PASSWORD`, which `clear_metrics_credentials` removes before a parse |
| `FABRIC_CONNECTION_ENV_LOCK` | `tests` in `commands.rs` | `FABRIC_CONNECTION` |
| `FABRIC_PAT_ENV_LOCK` | `tests` in `commands.rs` | `FABRIC_PAT` |

### Help text

A test can render help from the clap definition and assert on it, as
`tool_gate_preview_help_ends_with_examples` does with `Cli::command()` and
`render_long_help`. `only_certificates_describe_a_name_lookup_in_their_help` also calls
clap's `debug_assert`, which fails on a conflicting or malformed definition.

## Integration tests

Each file in [`tests/`](../../tests/) runs the built binary through
`env!("CARGO_BIN_EXE_fabric")`.

| File | Covers |
| --- | --- |
| [`lists_and_deletes.rs`](../../tests/lists_and_deletes.rs) | The tables lists print, the one-line confirmations of deletes and other changes, and what goes to standard output versus standard error |
| [`env_token_and_host_note.rs`](../../tests/env_token_and_host_note.rs) | The `note:` printed when both the token and the host come from the environment, including in the interactive shell |
| [`product_check.rs`](../../tests/product_check.rs) | Every request a host gets from a gateway command, `login`, and the interactive shell given a host and a token, and from a command of either product given a session token beside a saved connection. The build with the `agent-stream` feature, the default, asks the host which product it is once, without the token, and sends nothing more to one that answers as the other product. The build with `--no-default-features` never asks and sends only the command's own requests. Each test is compiled for one of the two builds only |
| [`agent_stream_feature.rs`](../../tests/agent_stream_feature.rs) | The build with `--no-default-features` rejects `fabric agent-stream`, and each account, credential, and integration group under it. The build with the `agent-stream` feature, the default, lists both appliances in its help, lists Agent Stream connections apart from the Agent Gateway ones, warns about a `#` in a connection name, prints the note for a token and host both from the environment, and sends `tokens list` with a token from the environment: after an anonymous probe when the host is from the environment too or the token is a session token, and without one for an access token beside a saved connection. Against `agent_stream_stand_in`, an Agent Stream stand-in built on `host_replying` that answers scripted replies and records each request, it checks that `secrets` hides the value Agent Stream sends unless `--reveal` is given and says why when `--reveal` gets no value, that `users delete` says whether the user was removed or kept, that a delete, revoke, deactivate, transfer, or key rotation that asks first, the Stream-only deletes and `prompts remove-version` included, refuses without a terminal and `--yes` and sends nothing, that with `--yes` the Stream-only deletes send the delete without asking, that `remove-version --dry-run` and `--yes` run without a terminal, that `api-keys create` sends the client id and labels and, like `rotate`, prints the secret alone on standard output, that `api-keys revoke` sends the actor, that `identities get` hides a `key_pair` with a note that names no flag, that the shared groups print the Agent Gateway tables and confirmation lines, that `connection-points create` prints only the new ID in table output, and with `--output json` the answer as Agent Stream sent it, that `certificates` never prints a private key, `delegation-vault` never prints a grant token, and `integrations` never prints a stored credential, each with a note naming what it hid, that `integrations` masks a nested credential with a placeholder that `create`, `update`, and `api put` refuse without sending, that `integrations config` and `runtime-variables` print what Agent Stream answers, that `integrations` has no command that tests or triggers one, that `certificates` has no `--reveal`, that a masked document sent to a command without `--reveal` is refused without naming that flag, that `notifications send-welcome` stops with no permission warning when the Terms gate refuses its recipient lookup, and warns then sends when the lookup lacks `users.view`, that a blocked `tenant-ownership set` names the Agent Stream `impact` command, that `audit list` prints no note about fields only Agent Gateway sends and reports the plain-text error Agent Stream answers when its audit log has not started, that `settings set` warns about the Agent Stream `audit_categories` field, that `metrics test-endpoint` prints no latency line, which Agent Stream does not send, and that `logs truncate` prints what Agent Stream removed. It also checks what the `governance` and `drift` commands print and how they exit: `governance verify` exits 1 with a security finding for a broken chain and 0 for an intact one, `governance records get` hides prompt content unless `--reveal` is given and then warns, `records list` never shows it and has no `--all`, `drift run` and `drift baseline set` refuse without a terminal and send nothing, `drift run --wait` exits 1 when the run is cancelled, and `drift runs get` hides replayed prompts unless `--reveal` is given. It checks what `prompts list` (table and JSON), `prompts render`, and `prompts create --dry-run` print, that a plain-text refusal from Agent Stream reaches standard error with a non-zero exit, and that `prompts update --file` notes each field Agent Stream sets that it put back and refuses a field a template does not have. It also checks what `members list`, `teams list`, and `teams create --dry-run` print, and that `members delete` shows Agent Stream's plain-text refusal and exits non-zero. It also checks what `providers list`, `providers models` and `providers delete --output json` print, and that a refusal from Agent Stream reaches standard error with a non-zero exit, that `providers connect` reads only the catalog and the surface, lists the changed provider fields of the surface and saves it, prints the surface read back with `--output json` and a preview with `--dry-run`, warns about a disabled provider and about plain http but not https, prints hints that run as written, and refuses a disabled model with a non-zero exit and saves nothing. Finally it checks what `surfaces features`, `surfaces features <id>`, and `surfaces budget` print, that `surfaces list --type llm` shows each surface's ID and a note when LAST USED can't be read, that `surfaces add-feature` reads the surface twice before it saves it, prints one JSON value on standard output with `--output json` and its notes on standard error, and shows the reason when Agent Stream refuses the save, with no advice that the surface may have been saved, and that an unknown feature name, or a list feature removed with neither `--item` nor `--all`, is refused before anything is sent. Each test is compiled for one of the two builds only |

Every run is isolated from your own configuration:

- `HOME` is a fresh temporary directory, and `XDG_CONFIG_HOME` is a directory inside it.
- A `config.toml` with a saved connection is written to both
  `Library/Application Support/fabric/` and `xdg/fabric/` under that home, because the
  configuration directory differs between macOS and Linux. `lists_and_deletes.rs` does
  that in its own `fabric` helper. The other files go through `fabric_in_fresh_home` in
  [`tests/common/fresh_home.rs`](../../tests/common/fresh_home.rs), which writes the
  files a test hands it into both directories. `agent_stream_feature.rs` and
  `product_check.rs` hand it a `config.toml`, an `agent-stream.toml`, both, or no file,
  depending on the test. A test that looks into the home afterwards makes it itself and
  runs `fabric_in_home` from the same file. The hosts those two files point at come from
  [`tests/common/recording_host.rs`](../../tests/common/recording_host.rs), which records
  each whole request, body included: `host_answering` answers the product probe and every
  other request apart, and `host_replying` answers each request with the scripted reply
  its method and path match.
- `FABRIC_HOST`, `FABRIC_CONNECTION`, and `FABRIC_TOKEN` are removed from the inherited
  environment, and each test sets only the ones it needs. `lists_and_deletes.rs` always
  sets `FABRIC_TOKEN` to a test value.
- The binary still uses the OS credential store, which the tests do not replace. A token
  from `FABRIC_TOKEN` or `--token` means none is read from it, but an
  `env_token_and_host_note.rs` test that passes no token, such as
  `a_host_from_the_environment_alone_prints_no_note`, looks up the `test` connection
  there before the command fails.

In `lists_and_deletes.rs`, the `fabric` helper takes a list of `Reply` values, built with
`reply(method, path, status, body)`, and starts a server on a thread that answers each
request whose method and path match, with `/api` added to the path and the query
ignored. Anything else gets `404 Not Found`. The helper returns an `Output` with
`stdout`, `stderr`, the recorded `requests`, and `success`. Its `FABRIC_TOKEN` has no
product's prefix, so the build with the `agent-stream` feature asks the saved host which
product it is first; the server answers that with a `404`, the command carries on, and
`requests` leaves that probe out.

`env_token_and_host_note.rs` needs no server: its saved and environment hosts are
unreachable loopback ports, and it asserts only on standard error.

## Running tests

| Command | Runs |
| --- | --- |
| `cargo test` | Everything |
| `cargo test --bin fabric` | Unit tests only |
| `cargo test --bin fabric <filter>` | Unit tests whose path contains `<filter>`, such as `surface_patch::` or `pkce_challenge` |
| `cargo test --test lists_and_deletes` | One integration test file |
| `cargo test --test lists_and_deletes <filter>` | Matching tests in that file |
| `cargo test --bin fabric os_keyring_round_trip -- --ignored` | The ignored keyring test. It writes, then deletes, a temporary entry in your real credential store. |
| `cargo test --no-run` | Compile the tests without running them |
| `cargo test --no-default-features` | Everything, with the `fabric agent-stream` commands left out. The `agent-stream` feature is on by default, so tests marked `#[cfg(feature = "agent-stream")]` run in a plain `cargo test`, and tests marked `#[cfg(not(feature = "agent-stream"))]` only run here. `tests/agent_stream_feature.rs` checks the build with the feature lists `fabric agent-stream` and the build without it rejects it. |

## End-to-end run against a real Agent Stream

[`scripts/agent-stream-e2e.sh`](../../scripts/agent-stream-e2e.sh) runs the steps of the
[Agent Stream quickstart](../agent-stream/QUICKSTART.md) with the built binary against a
running Agent Stream: sign in, create an LLM provider, create a surface with a prompt guard,
send requests, and read the audit entry. It also checks that an Agent Gateway command aimed at
the Agent Stream is refused, and runs the scenarios in [Scenarios](#scenarios). CI does not
run it, because it needs a running Agent Stream and writes to it.

It needs `curl` and `jq`, and `python3` with `MODEL=mock` to run the mock model. The setup
below also uses `openssl` to make the test token.

Each step prints one line with an id, such as `GR-2`, and `pass`, `fail`, or `judge` (a
result a person must read). The last line counts both, as in `--- 0 failed, 1 need a person
to read`. The lines are also saved in `results.tsv` in `OUT_DIR` (default
`target/e2e/<run id>`), with the CLI's standard error in `cli.log` next to it. A run with
`MODEL=mock` and `AS_TEST_TOKEN_FILE` records up to 29 checks. The other modes run fewer: 28
with `MODEL=mock` and `AS_TOKEN_FILE`, 24 with `MODEL=openai` and `AS_TEST_TOKEN_FILE`, and 23
with `MODEL=openai` and `AS_TOKEN_FILE`. `WP-2` needs the test sign-in, and the five mock only
scenarios are skipped with `openai`. A run also records fewer when a step it depends on fails,
for example `AU-3` and `PO-4` when the deny policy cannot be set. The script
tests the binary in `FABRIC_BIN` (default `target/debug/fabric`), and refuses an `AS_HOST`
that does not start with `https://`. It clears `FABRIC_HOST`, `FABRIC_TOKEN`, and
`FABRIC_CONNECTION` first, because they would override the connection it signs in with.
The script exits non-zero when a step fails or the mock model does not start.

Every record the script creates is named after the run id and deleted when it exits, and the
audit settings are put back. The API keys it creates are deleted by their client id before
their surface. Agent Stream also deletes a surface's API keys when the surface is deleted. When a cleanup step fails, the script names the record it left
and exits non-zero.

Your real CLI configuration and credential store hold the run's connection only during the
sign-in checks (`SI-1` to `SI-3`), unless logging it out fails. Sign-in saves a connection
named after the run id, as a login does. Right after `SI-3`, the script logs it out and makes
your previous connection current again, then prints which connection is current. When either
step fails, cleanup tries it again, and the run exits non-zero even when the retry works.
When cleanup cannot log out either, the run's connection and its token stay in your
configuration and credential store until you run the `logout` command below.

Logout makes the first remaining connection by name current when the removed one was
current. When no connection was current before the run and others are saved, the CLI has no
command to clear the current connection again, so the script prints a note naming the
connection that is current now. Commands without `-c` then go to that connection's Agent
Stream.

The script reads which connection is current with `fabric agent-stream config list` before
it signs in, and stops with exit 1 when that fails, so it never changes a configuration it
cannot put back.

Every later step sends the access token in `FABRIC_HOST` and `FABRIC_TOKEN`, which skips the
credential store. A current connection is still read from the configuration, but its host
and token are replaced by those two.

Before it signs in, the script prints the two commands that put your configuration back if
the run is killed during the sign-in checks, for example by `kill -9`:

```bash
fabric agent-stream logout -c <run id>
fabric agent-stream config use <previous connection>
```

When no connection was current before the run, it says so instead of printing the second
command.

A run killed with `kill -9` after the sign-in checks skips cleanup, so the run's records stay
on the Agent Stream. Each is named after the run id (`e2e-<UTC time>-<6 characters>`, printed
on the first line):

| Record | Name | Find it with |
| --- | --- | --- |
| Surfaces | `<run id>` and `<run id>-fakekey` | `fabric agent-stream surfaces list` |
| Secrets | `<run id>-model-key` and `<run id>-fake-key` | `fabric agent-stream secrets list` |
| Policy | `<run id>-allow` | `fabric agent-stream policies list` |
| LLM provider (`MODEL=mock`) | `<run id>-mock` | `fabric agent-stream providers list` |
| API keys | client ids `<run id>` and `<run id>-revoke` on surface `<run id>`, and `<run id>-fakekey` on surface `<run id>-fakekey` | `fabric agent-stream api-keys list --agent-id <surface>` |
| Access token (`AS_TEST_TOKEN_FILE`) | `<run id>`, valid for two hours | `fabric agent-stream tokens list` |
| Audit settings | the run turned on `audit_enabled` and the `policies` audit category | the values before the run are in `settings-before.json` in `OUT_DIR`; put them back with `jq '{audit_enabled, audit_categories}' settings-before.json \| fabric agent-stream settings set --file -` |

With `MODEL=mock`, the mock model also keeps running on `MOCK_PORT` until you stop it.

After `SI-3`, only `SI-2` has used a saved connection with its token from the credential
store. Every later Agent Stream command gives the host in `FABRIC_HOST`, so before each one the
CLI first asks the host which product it is with an anonymous `GET /api/v1/permissions/public`,
without the token. A saved connection used with its stored `aspat_` token skips that request.

These stay on the Agent Stream after the run, because Agent Stream keeps them or the CLI
cannot remove them:

- The deleted surfaces, which Agent Stream keeps as records with status `deleted`.
- The audit entries the requests left.
- With `AS_TEST_TOKEN_FILE`, the Administrator user the test sign-in creates, named after the
  run id, and its sign-in session. Agent Stream refuses to delete an administrator or the
  caller's own account.

### Against a local debug Agent Stream

A debug build of Agent Stream has a test sign-in route, so the script needs no browser.
From an Agent Stream checkout, prepare a separate instance and start it in test mode, with
the mock model's addresses allowed. Agent Stream refuses loopback upstreams otherwise: saving
the surface checks the base address, and each request checks the full endpoint.

```bash
./scripts/_prepare.sh debug envs/local-e2e --auto-accept   # prints the instance's ports
(umask 077; openssl rand -hex 24 > /path/to/test-token)
cd envs/local-e2e
AS_TEST_MODE=true AS_TEST_TOKEN="$(cat /path/to/test-token)" \
  AS_TEST_SERVICE_ENDPOINT_ALLOWLIST=http://127.0.0.1:18999,http://127.0.0.1:18999/v1/chat/completions \
  ../../target/debug/agent-stream --config config/config.toml
```

Then, from this repository:

```bash
cargo build
AS_HOST=https://localhost:<https port> AS_TEST_TOKEN_FILE=/path/to/test-token \
  ./scripts/agent-stream-e2e.sh
```

The script signs in through the test route, creates a two-hour access token with
`fabric agent-stream tokens create`, signs in with that token, and revokes it on exit. The
token gets only the scopes the run needs (`run_scopes` in the script), not the
Administrator's whole role.

### Model

| `MODEL` | Model | Guardrail check |
| --- | --- | --- |
| `mock` (default) | [`scripts/e2e/mock-llm.py`](../../scripts/e2e/mock-llm.py), started by the script on `MOCK_PORT` (default 18999). It answers with the text it received. | The model received `<EMAIL>` in place of the address |
| `openai` | OpenAI's `OPENAI_MODEL` (default `gpt-4o-mini`), with the key in `OPENAI_KEY_FILE` (default `~/.config/fabric-e2e/openai.key`) | The reply does not repeat the address, marked `judge` |

The mock picks how it answers from a tag in the last user message, because Agent Stream
sends the surface's own model name upstream. A request without a tag that sets
`"stream": true` gets the echo as server-sent events.

| Tag | Mock answer |
| --- | --- |
| none | `echo: <last user text>`, so the script sees what Agent Stream sent upstream |
| none, with `"stream": true` | The echo in three or more `chat.completion.chunk` events, a last chunk with `finish_reason` `stop` and a usage block, then `data: [DONE]` |
| `[e2e:fail]` | HTTP 500 with an OpenAI-style error body |
| `[e2e:slow]` | The echo after `SLOW_SECONDS` (default 12; keep it above 5, the surface timeout the slow scenario sets) |
| `[e2e:badjson]` | HTTP 200 as `application/json` with the body `{not json` |
| `[e2e:tool]` | A `get_weather` tool call with `finish_reason` `tool_calls` |

`GET /e2e/hits` on the mock returns how many chat completions it answered in each mode
(`echo`, `stream`, `fail`, `slow`, `badjson`, `tool`). The script reads it to tell how many
times Agent Stream called the model.

### Scenarios

After the audit entry, the script runs these in order. The model failures run last, and the
circuit breaker scenario last of all, because once the breaker opens the surface refuses
requests for 60 seconds. With `MODEL=openai` the scenarios marked mock only are skipped, with
a note.

| Id | Scenario | Passes when |
| --- | --- | --- |
| `MB-1` | A streamed request gets the reply in chunks | HTTP 200, `text/event-stream`, two or more chunks, last line `[DONE]`. With the mock, the joined text holds `<EMAIL>` and not the address; with `openai` it is marked `judge` |
| `MB-2` | A tool call from the model reaches the caller (mock only) | HTTP 200 with a `get_weather` tool call and `finish_reason` `tool_calls` |
| `RQ-3` | A wrong API key is refused | HTTP 401 or 403 |
| `RQ-4` | A revoked API key is refused | A second key gets HTTP 200, then 401 or 403 after `api-keys revoke` |
| `PO-3` | A deny policy refuses the request | With the policy's Rego set to `default allow := false`, HTTP 403 and, with the mock, no model call. Another 4xx is marked `judge`. With the mock, it fails when the model call count cannot be read; with `openai` model calls are not measured |
| `AU-3` | The audit log records the deny | `audit list --decision deny --filter <surface>` has an entry for the surface whose `event.policy_decision.decision` is `deny`, asked up to five times a second apart |
| `PO-4` | The allow policy is put back and requests pass again | HTTP 200 |
| `MB-3` | A model error becomes a clean 502 (mock only) | HTTP 502 with code `provider_error`, no API key in the body, and at least one model call |
| `MB-4` | A model that sends broken JSON becomes a 502 (mock only) | HTTP 502 and at least one model call |
| `MB-5` | A slow model times out with 504 (mock only) | With `request_timeout_seconds` set to 5, HTTP 504 with code `provider_timeout`, sooner than `SLOW_SECONDS`, and at least one model call |
| `MB-6` | Repeated model errors open the circuit breaker (mock only) | With `circuit_breaker` set to 5 failures, the sixth failing request is answered without reaching the model. A breaker that opens after another count is marked `judge` with the counts. It fails when the breaker does not open within 8 attempts, or the model call count cannot be read |
| `PR-3` | A refused stored key does not reach the caller | A second surface on the real OpenAI API with a made-up stored key: HTTP 502, `upstream_status` 401, and no part of the key in the reply. Needs internet access to `api.openai.com` but no OpenAI account. When Agent Stream could not reach OpenAI, it is marked `judge`: no `upstream_status`, and either a 502 whose whole message holds `error sending request` or a 504 `provider_timeout`. It is also marked `judge` when Agent Stream gives no answer within curl's 60 seconds (status `000`). Any other answer fails, as does a failed create of the fake secret, surface, or API key |

### Against another Agent Stream

Put an access token (`aspat_...`, or the older `atgpat_...`) for an account that can
manage surfaces, secrets, policies, settings, and the Model catalog in a file, and pass it
as `AS_TOKEN_FILE` in place of `AS_TEST_TOKEN_FILE`. Use `MODEL=openai`, since a remote
Agent Stream cannot reach the mock on your machine. The script does not revoke a token it was given.

The run turns on the appliance-wide audit log and its policy decision category until
cleanup puts the saved settings back. Two runs that overlap can leave the settings changed,
because the second run saves the first run's settings as the ones to put back.

## Coverage

CI's `coverage` job fails below 80% coverage, the threshold set in
[`.github/workflows/checks.yaml`](../../.github/workflows/checks.yaml). New code that is
reachable only through a gateway call is covered by running the command against a local
server, as above, not by skipping it.

## Before opening a pull request

The checks from [`CONTRIBUTING.md`](../../CONTRIBUTING.md):

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test --no-default-features
```

The last two lint and test the build without the `agent-stream` feature, which CI's
`agent-stream` job runs on every pull request.

And, when you added or updated a dependency:

```bash
cargo deny check
```

## Related

- [`ARCHITECTURE.md`](../../ARCHITECTURE.md): the code the tests exercise.
- [`GETTING_STARTED.md`](GETTING_STARTED.md): build and run the CLI, and the CI toolchain.
- [`MAKING_CHANGES.md`](MAKING_CHANGES.md): which tests each recipe needs.
- [`CONTRIBUTING.md`](../../CONTRIBUTING.md): what a contribution has to include.
