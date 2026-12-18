#!/usr/bin/env bash
# Runs the Agent Stream quickstart end to end with a built `fabric` binary
# against a real Agent Stream: sign in, create an LLM provider, create a
# surface with a prompt guard guardrail, send it requests, and read the audit
# entry a request left. It also checks that an Agent Gateway command aimed at
# the Agent Stream is refused, that wrong and revoked API keys and a deny
# policy are refused, and, with the mock model, how Agent Stream passes on a
# streamed reply, a tool call, a model error, broken JSON, a slow model, and
# repeated failures that open the circuit breaker. Every record it creates carries the run id
# and is deleted again on exit, API keys included, and the audit settings are put back. When a
# cleanup step fails, the script says which record is left and exits non-zero.
#
# Some things stay behind on purpose, because Agent Stream keeps them or the CLI cannot
# remove them:
#   - the deleted surfaces, which Agent Stream keeps as records with status deleted
#   - the audit entries the requests left
#   - with AS_TEST_TOKEN_FILE, the Administrator user the debug test sign-in creates, named
#     after the run id, and its sign-in session. Agent Stream refuses to delete an
#     administrator or the caller's own account
#
# Not run by CI: it needs a running Agent Stream and writes to it.
#
# FABRIC_HOST, FABRIC_TOKEN, and FABRIC_CONNECTION are cleared at the start, because they
# would override the connection the script signs in with.
#
# Settings (environment):
#   AS_HOST          Agent Stream address, for example https://localhost:8624 (required,
#                    https:// only)
#   AS_TOKEN_FILE    file holding an access token (aspat_..., or the older
#                    atgpat_...) for an account that can manage surfaces,
#                    secrets, policies, settings, and the Model catalog
#   AS_TEST_TOKEN_FILE  instead of AS_TOKEN_FILE, for a local debug Agent Stream started
#                    with AS_TEST_MODE=true: the file holding its AS_TEST_TOKEN. The
#                    script signs in through the debug test sign-in route, then creates
#                    a two-hour access token with the CLI and revokes it on exit. The
#                    token gets only the scopes the run needs (run_scopes below)
#   MODEL            mock (default) or openai
#   MOCK_PORT        port for scripts/e2e/mock-llm.py with MODEL=mock (default 18999).
#                    Agent Stream refuses loopback upstreams, so a debug Agent Stream
#                    must list both http://127.0.0.1:PORT and
#                    http://127.0.0.1:PORT/v1/chat/completions in
#                    AS_TEST_SERVICE_ENDPOINT_ALLOWLIST
#   SLOW_SECONDS     how long the mock model waits in its slow mode (default 12)
#   OPENAI_KEY_FILE  file holding an OpenAI API key with MODEL=openai
#                    (default ~/.config/fabric-e2e/openai.key)
#   OPENAI_MODEL     model with MODEL=openai (default gpt-4o-mini)
#   FABRIC_BIN       the binary under test (default target/debug/fabric)
#   OUT_DIR          where results.tsv and step logs go (default target/e2e/RUN_ID)
#
# The sign-in checks save a connection named after the run id in the real CLI
# configuration and OS credential store, as a user's login does. Right after
# them the script logs it out and makes the connection that was current before
# the run current again, and cleanup tries again when either fails. Every later
# step sends the access token in FABRIC_TOKEN and FABRIC_HOST, which skips the
# credential store: a current connection is still read from the configuration,
# but its host and token are replaced by those two. The script stops before it
# signs in when it cannot read which connection is current, and prints the two
# commands that put the configuration back if the run is killed during the
# sign-in checks.
#
# Tokens and keys are kept in shell variables and passed on standard input or
# in FABRIC_TOKEN, never as arguments or in the logs.
set -uo pipefail
unset FABRIC_HOST FABRIC_TOKEN FABRIC_CONNECTION

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${AS_HOST:?set AS_HOST to the Agent Stream address}"
model="${MODEL:-mock}"
mock_port="${MOCK_PORT:-18999}"
slow_seconds="${SLOW_SECONDS:-12}"
openai_key_file="${OPENAI_KEY_FILE:-${HOME}/.config/fabric-e2e/openai.key}"
openai_model="${OPENAI_MODEL:-gpt-4o-mini}"
fabric="${FABRIC_BIN:-${root}/target/debug/fabric}"
# Lowercase letters, digits, and '-' only, so it is valid in every id built from it.
run_id="e2e-$(date -u +%Y%m%d%H%M%S)-$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 6)"
out_dir="${OUT_DIR:-${root}/target/e2e/${run_id}}"
results="${out_dir}/results.tsv"

for tool in curl jq; do
  command -v "${tool}" >/dev/null || { echo "needs ${tool}" >&2; exit 2; }
done
[[ -x "${fabric}" ]] || { echo "no fabric binary at ${fabric}; run cargo build" >&2; exit 2; }
case "${model}" in
  mock | openai) ;;
  *) echo "MODEL must be mock or openai" >&2; exit 2 ;;
esac
if [[ "${model}" == mock ]]; then
  command -v python3 >/dev/null || { echo "needs python3 to run the mock model" >&2; exit 2; }
fi
# Agent Stream serves HTTPS only, and the script sends credentials to AS_HOST.
[[ "${AS_HOST}" == https://* ]] || { echo "AS_HOST must start with https://" >&2; exit 2; }

umask 077
mkdir -p "${out_dir}"
printf 'id\tcapability\tscenario\tresult\tdetail\n' >"${results}"
failures=0
judges=0

connection="${run_id}"
surface="${run_id}"
policy="${run_id}-allow"
secret="${run_id}-model-key"
provider="${run_id}-mock"
session=""
access_token=""
minted_token_id=""
revoked_key_id=""
revoke_client="${run_id}-revoke"
# Set after the sign-in checks: `as` then sends the access token in the
# environment instead of using the saved connection.
use_env=""
# Set once the run's connection is logged out, so cleanup does not log out again.
signed_out=""
# Set once the connection that was current before the run is current again, so
# cleanup does not try again.
restored=""
# Set when logging out or putting the previous connection back right after the
# sign-in checks fails, so the run exits non-zero even when cleanup's retry works.
sign_out_failed=""
fake_surface="${run_id}-fakekey"
fake_secret="${run_id}-fake-key"
mock_pid=""
previous_connection=""
# What cleanup undoes, newest last. A record is added before its create call, so
# a run stopped during the call still deletes it; not_created names the records
# whose create call failed, where a failed delete is expected.
created=()
not_created=" "

record() { # id capability scenario result(pass|fail|judge) detail
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >>"${results}"
  printf '%-6s %-5s %s: %s\n' "$1" "$4" "$3" "$5"
  case "$4" in
    fail) failures=$((failures + 1)) ;;
    judge) judges=$((judges + 1)) ;;
  esac
  return 0
}

# Runs the CLI on the saved connection during the sign-in checks, and with the
# access token in the environment after them; stdout to the caller, stderr to
# the step log.
as() {
  if [[ -n "${use_env}" ]]; then
    as_token "$@"
  else
    "${fabric}" agent-stream -c "${connection}" "$@" 2>>"${out_dir}/cli.log"
  fi
}

# Runs the CLI with the run's access token, without the credential store. A
# current connection is still read, but its host and token are replaced.
as_token() {
  FABRIC_HOST="${AS_HOST}" FABRIC_TOKEN="${access_token}" "${fabric}" agent-stream "$@" 2>>"${out_dir}/cli.log"
}

# Notes that a record's create call failed, so cleanup expects its delete to fail.
create_failed() { # item
  not_created+="$1 "
}

# Puts back the audit settings saved before the run.
restore_settings() {
  jq '{audit_enabled, audit_categories}' "${out_dir}/settings-before.json" |
    as settings set --file - >/dev/null
}

# The scopes the run's own access token gets with AS_TEST_TOKEN_FILE: only what
# the steps below use, not the signed-in Administrator's whole role.
run_scopes=(
  surfaces.view surfaces.edit surfaces.delete pipes.view pipes.edit pipes.delete
  secrets.view secrets.edit secrets.delete api_keys.view api_keys.edit api_keys.delete
  policies.view policies.edit policies.delete settings.view settings.edit audit.view
  llm_catalog.edit
)

# Runs the CLI with the debug sign-in session instead of the saved connection.
as_session() {
  FABRIC_HOST="${AS_HOST}" FABRIC_TOKEN="${session}" "${fabric}" agent-stream "$@" 2>>"${out_dir}/cli.log"
}

# Revokes the access token the run created with the token itself, and with the
# debug sign-in session when Agent Stream refuses that.
revoke_minted_token() {
  if [[ -n "${access_token}" ]] && as_token tokens revoke "${minted_token_id}" --yes >/dev/null; then
    return 0
  fi
  as_session tokens revoke "${minted_token_id}" --yes >/dev/null
}

# Prints the ids of the access tokens named after the run id; fails when the
# list cannot be read.
minted_token_ids() {
  as_session tokens list -o json | jq -r --arg n "${run_id}" '.access_tokens[]? | select(.name == $n) | .id'
}

# Deletes every API key a surface lists for a client id. Returns 3 when the
# surface lists none, as after a create call that never finished.
delete_api_keys() { # surface client-id
  local ids id
  ids="$(as api-keys list --agent-id "$1" -o json | jq -r --arg c "$2" '.[]? | select(.client_id == $c) | .key_id')" ||
    return 1
  [[ -n "${ids}" ]] || return 3
  for id in ${ids}; do
    as api-keys delete "${id}" --agent-id "$1" --yes >/dev/null || return 1
  done
}

# Whether the run's connection is saved. Fails only when the list says it is
# not, so a list that cannot be read still lets logout try.
connection_saved() {
  local listed
  listed="$("${fabric}" agent-stream config list -o json 2>>"${out_dir}/cli.log")" || return 0
  jq -e --arg c "${connection}" '.[]? | select(.name == $c)' <<<"${listed}" >/dev/null
}

# Prints the name of the current connection, or an empty line when none is
# current; fails when the saved connections cannot be read.
current_connection() {
  local listed
  listed="$("${fabric}" agent-stream config list -o json 2>>"${out_dir}/cli.log")" || return 1
  jq -er 'if type == "array" then (map(select(.current == true) | .name) | first // "")
    else error("config list did not answer with a list") end' <<<"${listed}" 2>>"${out_dir}/cli.log"
}

# Logs out of the run's connection, which deletes its credential store entry
# and the saved connection. Logout makes the first remaining connection by name
# current, so put_back_previous follows it.
log_out() {
  "${fabric}" agent-stream -c "${connection}" logout >/dev/null 2>>"${out_dir}/cli.log" || return 1
  signed_out=1
}

# Makes the connection that was current before the run current again, and
# says which connection is current now. The CLI cannot clear the current
# connection, so when none was current before the run and logout made one
# current, it says which one. Fails when the previous connection cannot be made
# current or the saved connections cannot be read.
put_back_previous() {
  local now
  now="$(current_connection)" || return 1
  if [[ -n "${previous_connection}" && "${now}" != "${previous_connection}" ]]; then
    "${fabric}" agent-stream config use "${previous_connection}" >/dev/null 2>>"${out_dir}/cli.log" || return 1
    now="$(current_connection)" || return 1
    [[ "${now}" == "${previous_connection}" ]] || return 1
  fi
  restored=1
  if [[ -n "${previous_connection}" ]]; then
    echo "${previous_connection} is the current connection, as before the run"
  elif [[ -n "${now}" ]]; then
    echo "note: no connection was current before the run, but logout made ${now} current, and the CLI" \
      "cannot clear the current connection; commands without -c now go to ${now}'s Agent Stream" >&2
  else
    echo "no connection is current, as before the run"
  fi
}

# What to run when the previous connection could not be made current again.
put_back_hint() {
  if [[ -n "${previous_connection}" ]]; then
    echo "run: fabric agent-stream config use ${previous_connection}"
  else
    echo "run: fabric agent-stream config list"
  fi
}

cleanup() {
  local rc=$? item what verb act step_rc logged_out cleanup_failed=0
  # A second Ctrl-C, a TERM, or a closed terminal must not stop the cleanup.
  trap '' INT TERM HUP
  set +e
  echo "--- cleanup"
  for ((i = ${#created[@]} - 1; i >= 0; i--)); do
    item="${created[i]}"
    verb="removed" act="remove"
    case "${item}" in
      surface) what="surface ${surface}"; as surfaces delete "${surface}" --yes >/dev/null ;;
      fake-surface) what="surface ${fake_surface}"; as surfaces delete "${fake_surface}" --yes >/dev/null ;;
      fake-secret) what="secret ${fake_secret}"; as secrets delete "${fake_secret}" --yes >/dev/null ;;
      caller-key) what="the API keys of client ${surface} on surface ${surface}"; delete_api_keys "${surface}" "${surface}" ;;
      revoked-key)
        what="the API keys of client ${revoke_client} on surface ${surface}"
        delete_api_keys "${surface}" "${revoke_client}"
        ;;
      fake-key)
        what="the API keys of client ${fake_surface} on surface ${fake_surface}"
        delete_api_keys "${fake_surface}" "${fake_surface}"
        ;;
      policy) what="policy ${policy}"; as policies delete "${policy}" --yes >/dev/null ;;
      secret) what="secret ${secret}"; as secrets delete "${secret}" --yes >/dev/null ;;
      provider) what="provider ${provider}"; as providers delete "${provider}" --yes </dev/null >/dev/null ;;
      settings) verb="put back" act="put back"; what="the audit settings"; restore_settings ;;
      login)
        # Logged out and put back right after the sign-in checks, unless one
        # of them failed or the run stopped before them.
        logged_out=""
        if [[ -n "${signed_out}" ]]; then
          logged_out=1
        elif ! connection_saved; then
          echo "connection ${connection} is not saved, so there is nothing to log out of"
          logged_out=1
        elif log_out; then
          echo "logged out of connection ${connection}"
          logged_out=1
        else
          echo "could not log out of connection ${connection}, see cli.log;" \
            "run: fabric agent-stream logout -c ${connection}" >&2
          cleanup_failed=1
        fi
        # With the run's connection still saved and none current before the
        # run, there is nothing to put back.
        if [[ -z "${restored}" && (-n "${logged_out}" || -n "${previous_connection}") ]] &&
          ! put_back_previous; then
          echo "could not put back the connection that was current before the run, see cli.log; $(put_back_hint)" >&2
          cleanup_failed=1
        fi
        continue
        ;;
      token)
        verb="revoked" act="revoke"
        # A run stopped during the create call has no id yet; the token is
        # found by its name, the run id.
        if [[ -z "${minted_token_id}" ]] && ! minted_token_id="$(minted_token_ids | head -1)"; then
          echo "could not look up access token ${run_id}, see cli.log" >&2
          cleanup_failed=1
          continue
        fi
        if [[ -z "${minted_token_id}" ]]; then
          echo "found no access token named ${run_id}, so there is nothing to revoke"
          continue
        fi
        what="access token ${minted_token_id}"
        revoke_minted_token
        ;;
      *) continue ;;
    esac
    step_rc=$?
    if [[ ${step_rc} -eq 0 ]]; then
      echo "${verb} ${what}"
    elif [[ ${step_rc} -eq 3 ]]; then
      echo "found none of ${what}, so there is nothing to ${act}"
    elif [[ "${not_created}" == *" ${item} "* ]]; then
      echo "did not ${act} ${what}: its create call failed, so it may not exist"
    else
      echo "could not ${act} ${what}, see cli.log" >&2
      cleanup_failed=1
    fi
  done
  [[ -n "${mock_pid}" ]] && kill "${mock_pid}" 2>/dev/null
  echo "results: ${results}"
  if [[ ${rc} -eq 0 && -n "${sign_out_failed}" ]]; then
    echo "exits non-zero: the CLI configuration was not put back right after the sign-in checks" >&2
    rc=1
  fi
  if [[ ${rc} -eq 0 && ${cleanup_failed} -ne 0 ]]; then
    rc=1
  fi
  exit "${rc}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

echo "run ${run_id} against ${AS_HOST} with model ${model}; binary $("${fabric}" --version)"
# Without this answer the script cannot put the current connection back after
# the sign-in checks, so it stops before it changes anything.
if ! previous_connection="$(current_connection)"; then
  echo "could not read which Agent Stream connection is current with" \
    "\`fabric agent-stream config list -o json\`, see ${out_dir}/cli.log; stopping before sign-in" >&2
  exit 1
fi
echo "if this run is killed during the sign-in checks, put your CLI configuration back with:"
echo "  fabric agent-stream logout -c ${connection}"
if [[ -n "${previous_connection}" ]]; then
  echo "  fabric agent-stream config use ${previous_connection}"
else
  echo "  (no connection was current before the run; if logout makes another one current," \
    "fabric agent-stream config list shows which)"
fi

# ---- Get an access token -------------------------------------------------
if [[ -n "${AS_TOKEN_FILE:-}" ]]; then
  access_token="$(tr -d '[:space:]' <"${AS_TOKEN_FILE}")"
elif [[ -n "${AS_TEST_TOKEN_FILE:-}" ]]; then
  session="$(printf 'X-Test-Token: %s\n' "$(tr -d '[:space:]' <"${AS_TEST_TOKEN_FILE}")" |
    curl -sS --max-time 20 -X POST "${AS_HOST}/api/internal/test-support/auth/login" -H @- \
      -H 'content-type: application/json' -d "{\"username\":\"${run_id}\"}" | jq -r '.session_token // empty')"
  [[ -n "${session}" ]] || { echo "the debug test sign-in gave no session; is AS_TEST_MODE on?" >&2; exit 1; }
  expires="$(date -u -v+2H +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+2 hours' +%Y-%m-%dT%H:%M:%SZ)"
  # The JSON answer holds the secret as `token` and its id as `id`.
  scope_args=()
  for scope in "${run_scopes[@]}"; do scope_args+=(--scope "${scope}"); done
  created+=(token)
  minted="$(as_session tokens create --name "${run_id}" --description "end-to-end run" "${scope_args[@]}" \
    --expires-at "${expires}" -o json)"
  minted_token_id="$(printf '%s' "${minted}" | jq -r '.id // empty' 2>/dev/null)"
  access_token="$(printf '%s' "${minted}" | jq -r '.token // empty' 2>/dev/null)"
  minted=""
else
  echo "set AS_TOKEN_FILE or AS_TEST_TOKEN_FILE" >&2
  exit 2
fi
[[ "${access_token}" == aspat_* || "${access_token}" == atgpat_* ]] ||
  { echo "no access token (aspat_... or atgpat_...) to sign in with" >&2; exit 1; }

# ---- 1. Sign in ----------------------------------------------------------
created+=(login)
if printf '%s' "${access_token}" |
  "${fabric}" agent-stream -c "${connection}" login --host "${AS_HOST}" --token-stdin \
    >"${out_dir}/login.out" 2>>"${out_dir}/cli.log"; then
  record SI-1 sign-in "login with an access token on stdin" pass "connection ${connection} saved"
else
  record SI-1 sign-in "login with an access token on stdin" fail "see cli.log"
  exit 1
fi
whoami="$(as whoami -o json)"
if jq -e --arg h "${AS_HOST}" 'tostring | contains($h)' <<<"${whoami}" >/dev/null; then
  record SI-2 sign-in "whoami names the Agent Stream" pass "host ${AS_HOST}"
else
  record SI-2 sign-in "whoami names the Agent Stream" fail "host missing from whoami"
fi
listed="$("${fabric}" agent-stream config list -o json 2>/dev/null)"
if jq -e --arg c "${connection}" '.[] | select(.name == $c and .current == true)' <<<"${listed}" >/dev/null; then
  record SI-3 sign-in "the new connection is saved and current" pass "config list"
else
  record SI-3 sign-in "the new connection is saved and current" fail "$(jq -c 'map(.name)' <<<"${listed}")"
fi

# The real configuration holds the run's connection only for the checks above;
# the steps below send the access token in the environment.
use_env=1
if ! log_out; then
  sign_out_failed=1
  echo "could not remove the sign-in connection ${connection}, see cli.log; cleanup tries again" >&2
else
  echo "removed the sign-in connection ${connection}"
  if ! put_back_previous; then
    sign_out_failed=1
    echo "could not put back the connection that was current before the run, see cli.log; cleanup tries again" >&2
  fi
fi

# ---- 2. Wrong product is refused -----------------------------------------
check_refused() { # id scenario token
  local text rc
  text="$(FABRIC_HOST="${AS_HOST}" FABRIC_TOKEN="$3" "${fabric}" agent-gateway surfaces list 2>&1)"
  rc=$?
  text="$(grep -v '^note:' <<<"${text}" | head -1 | cut -c1-160)"
  if [[ ${rc} -ne 0 && "${text}" == *"fabric agent-stream"* ]]; then
    record "$1" wrong-product "$2" pass "refused: ${text}"
  else
    record "$1" wrong-product "$2" fail "exit ${rc}: ${text}"
  fi
}
check_refused WP-1 "Agent Gateway command with an Agent Stream access token is refused" "${access_token}"
if [[ -n "${session}" ]]; then
  check_refused WP-2 "Agent Gateway command with a session token at an Agent Stream host is refused" "${session}"
fi

# ---- 3. LLM provider -------------------------------------------------------
if [[ "${model}" == mock ]]; then
  SLOW_SECONDS="${slow_seconds}" python3 -I "${root}/scripts/e2e/mock-llm.py" "${mock_port}" 2>"${out_dir}/mock-llm.log" &
  mock_pid=$!
  mock_ready=""
  for _ in $(seq 1 25); do
    curl -sf "http://127.0.0.1:${mock_port}/v1/models" >/dev/null && { mock_ready=1; break; }
    sleep 0.2
  done
  # Another process on the port could answer in its place, so the mock itself must be running.
  if [[ -z "${mock_ready}" ]] || ! kill -0 "${mock_pid}" 2>/dev/null; then
    echo "the mock model did not start on port ${mock_port}; see mock-llm.log" >&2
    exit 1
  fi
  # The catalog only takes a public base URL; the surface points at the mock.
  created+=(provider)
  if as providers create --id "${provider}" --name "E2E mock ${run_id}" \
    --base-url https://example.com --api-schema openai >/dev/null; then
    if as providers get "${provider}" -o json | jq -e '.api_schema == "openai"' >/dev/null; then
      record PR-1 provider "create a custom LLM provider in the Model catalog" pass "${provider}"
    else
      record PR-1 provider "create a custom LLM provider in the Model catalog" fail "get did not return it"
    fi
  else
    create_failed provider
    record PR-1 provider "create a custom LLM provider in the Model catalog" fail "see cli.log"
  fi
  provider_type="${provider}"
  model_name="e2e-echo"
  provider_sets=(--set "pipe_type.provider.base_url=http://127.0.0.1:${mock_port}")
  model_key="unused"
else
  [[ -r "${openai_key_file}" ]] || { record PR-0 provider "OpenAI key file" fail "missing ${openai_key_file}"; exit 1; }
  model_key="$(tr -d '[:space:]' <"${openai_key_file}")"
  if as providers models openai -o json | jq -e --arg m "${openai_model}" 'tostring | contains($m)' >/dev/null; then
    record PR-1 provider "the catalog lists the OpenAI provider and model" pass "${openai_model}"
  else
    record PR-1 provider "the catalog lists the OpenAI provider and model" fail "${openai_model} not listed"
  fi
  provider_type="openai"
  model_name="${openai_model}"
  provider_sets=()
fi
created+=(secret)
if printf '%s' "${model_key}" | as secrets create --name "E2E ${run_id}" --secret-id "${secret}" \
  --value-stdin --type ApiKey >/dev/null; then
  record PR-2 provider "save the model key as a secret" pass "${secret}"
else
  create_failed secret
  record PR-2 provider "save the model key as a secret" fail "see cli.log"
fi

# ---- 4. Policy and audit settings ------------------------------------------
printf 'package llm.policy\n\ndefault allow := true\n' >"${out_dir}/allow.rego"
created+=(policy)
if as policies create --id "${policy}" --name "E2E allow ${run_id}" --policy-type llm \
  --policy-file "${out_dir}/allow.rego" >/dev/null; then
  record PO-1 audit "create an allow-all LLM policy" pass "${policy}"
else
  create_failed policy
  record PO-1 audit "create an allow-all LLM policy" fail "see cli.log"
fi
if as settings show --output json >"${out_dir}/settings-before.json"; then
  created+=(settings)
  if jq '{audit_enabled: true, audit_categories: ((.audit_categories // {}) + {policies: true})}' \
    "${out_dir}/settings-before.json" | as settings set --file - -o json >"${out_dir}/settings-after.json" &&
    jq -e '.audit_enabled == true and .audit_categories.policies == true' "${out_dir}/settings-after.json" >/dev/null; then
    record PO-2 audit "turn on the audit log for policy decisions" pass "other categories kept"
  else
    record PO-2 audit "turn on the audit log for policy decisions" fail "see settings-after.json"
  fi
else
  record PO-2 audit "turn on the audit log for policy decisions" fail "settings show failed"
fi

# ---- 5. Surface with a guardrail -------------------------------------------
created+=(surface)
if as surfaces create --id "${surface}" --name "E2E ${run_id}" \
  --set pipe_type.type=llm \
  --set "pipe_type.provider.provider_type=${provider_type}" \
  --set "pipe_type.provider.model=${model_name}" \
  --set "pipe_type.provider.api_key_secret=${secret}" \
  ${provider_sets[@]+"${provider_sets[@]}"} \
  --set "route=/llm/${surface}" \
  --set "opa_policy={\"enabled\":true,\"policy_definition_id\":\"${policy}\"}" \
  --set "source_auth={\"type\":\"api_key_provider\",\"agent_id\":\"${surface}\",\"extraction\":{\"source\":\"http_header\",\"field\":\"X-API-Key\"}}" \
  >/dev/null; then
  record SU-1 surface "create an LLM surface with a policy and API keys" pass "/llm/${surface}"
else
  create_failed surface
  record SU-1 surface "create an LLM surface with a policy and API keys" fail "see cli.log"
  exit 1
fi
created+=(caller-key)
caller_key="$(as api-keys create "${surface}" --client-id "${surface}")"
if [[ -n "${caller_key}" ]]; then
  record SU-2 surface "create an API key" pass "key printed once, length ${#caller_key}"
else
  record SU-2 surface "create an API key" fail "no key"
fi
if as surfaces add-feature "${surface}" prompt-guard \
  --json '{"enabled":true,"request":[{"regex":{"action":"mask","rules":[{"builtin":"email"}]}}]}' >/dev/null &&
  as surfaces features "${surface}" -o json | jq -e 'tostring | test("prompt.guard")' >/dev/null; then
  record GR-1 guardrail "add a prompt guard that masks email addresses" pass "features lists prompt-guard"
else
  record GR-1 guardrail "add a prompt guard that masks email addresses" fail "see cli.log"
fi

# ---- Helpers for the requests below ----------------------------------------
# Sends a chat body to the surface. The API key goes to curl on standard
# input, not as an argument. The answer is saved as NAME.json, its headers as
# NAME.headers, and "status seconds" as NAME.status in out_dir; prints the
# status. Extra arguments go to curl after the defaults, so they win.
chat() { # name key body [curl options]
  local name="$1" key="$2" data="$3"
  shift 3
  printf 'X-API-Key: %s\n' "${key}" |
    curl -sS --max-time 60 "$@" -H @- -H 'content-type: application/json' -d "${data}" \
      -D "${out_dir}/${name}.headers" -o "${out_dir}/${name}.json" -w '%{http_code} %{time_total}' \
      "${endpoint}" >"${out_dir}/${name}.status" 2>>"${out_dir}/curl.log"
  cut -d' ' -f1 "${out_dir}/${name}.status"
}

# A chat body with one user message.
chat_body() { # text
  jq -nc --arg m "${model_name}" --arg t "$1" '{model: $m, max_tokens: 60, messages: [{role: "user", content: $t}]}'
}

# The error code of a saved answer, empty when it has none.
error_code() { # name
  jq -r '.error.code? // empty' "${out_dir}/$1.json" 2>/dev/null
}

# How many chat completions of one mode the mock model has answered so far.
# Prints nothing and fails when the count cannot be read.
mock_hits() { # mode
  curl -sSf --max-time 5 "http://127.0.0.1:${mock_port}/e2e/hits" 2>>"${out_dir}/curl.log" |
    jq -er --arg m "$1" '.[$m] // 0 | numbers' 2>/dev/null
}

# How many chat completions of one mode the mock model answered since it had
# answered BEFORE. Prints nothing when either count could not be read.
mock_hits_since() { # mode before
  local now
  [[ -n "$2" ]] && now="$(mock_hits "$1")" && printf '%s\n' $((now - $2))
}

# The newest policy decision with this outcome for the run's surface. Asks up to
# five times, a second apart, so an entry written just after the answer is found.
audit_decision() { # allow|deny
  local found="" _
  for _ in 1 2 3 4 5; do
    found="$(as audit list --category policy_decision --scope pipe --decision "$1" --filter "${surface}" \
      --limit 50 -o json | jq -c --arg s "${surface}" '[.events[]? | select(.surface_id == $s)][0] // empty' 2>/dev/null)"
    [[ -n "${found}" ]] && break
    sleep 1
  done
  printf '%s' "${found}"
}

# True with MODEL=mock; otherwise prints that the scenarios were skipped.
mock_only() { # ids
  [[ "${model}" == mock ]] && return 0
  echo "skipped $1: they need MODEL=mock"
  return 1
}

# ---- 6. Requests -----------------------------------------------------------
endpoint="${AS_HOST}/llm/${surface}/v1/chat/completions"
email="jane@example.com"
body="$(jq -nc --arg m "${model_name}" --arg e "${email}" \
  '{model: $m, max_tokens: 60, messages: [{role: "user", content: ("Repeat this text exactly, nothing else: Write one line to " + $e)}]}')"
status="$(chat reply "${caller_key}" "${body}")"
reply="$(jq -r '.choices[0].message.content // empty' "${out_dir}/reply.json" 2>/dev/null)"
if [[ "${status}" == 200 && -n "${reply}" ]]; then
  record RQ-1 request "a request with the API key gets a model reply" pass "HTTP 200"
else
  record RQ-1 request "a request with the API key gets a model reply" fail "HTTP ${status}: $(head -c 200 "${out_dir}/reply.json")"
fi
if [[ "${model}" == mock ]]; then
  # The mock echoes what it received, so the reply shows what the model saw.
  if [[ "${reply}" != *"${email}"* && "${reply}" == *"<EMAIL>"* ]]; then
    record GR-2 guardrail "the model receives the email masked" pass "model saw: ${reply}"
  else
    record GR-2 guardrail "the model receives the email masked" fail "model saw: ${reply}"
  fi
elif [[ -n "${reply}" ]]; then
  if [[ "${reply}" != *"${email}"* ]]; then
    record GR-2 guardrail "the email is not in the model reply" judge "reply: $(head -c 120 <<<"${reply}")"
  else
    record GR-2 guardrail "the email is not in the model reply" fail "reply repeats the email"
  fi
fi
status="$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' "${endpoint}" \
  -H 'content-type: application/json' -d "${body}")"
if [[ "${status}" == 401 || "${status}" == 403 ]]; then
  record RQ-2 request "a request without an API key is refused" pass "HTTP ${status}"
else
  record RQ-2 request "a request without an API key is refused" fail "HTTP ${status}"
fi

# ---- 7. Audit entry --------------------------------------------------------
entry="$(audit_decision allow)"
if jq -e '.event.policy_decision.decision == "allow"' <<<"${entry}" >/dev/null 2>&1; then
  record AU-1 audit "read the policy decision the request left" pass \
    "$(jq -r '.event.policy_decision | "\(.decision) by \(.policy_definition_id) via \(.caller_auth_method)"' <<<"${entry}")"
else
  record AU-1 audit "read the policy decision the request left" fail "no allow entry for ${surface}"
fi
if [[ -n "${entry}" && "${entry}" != *"${email}"* && "${entry}" != *"${caller_key}"* ]]; then
  record AU-2 audit "the audit entry holds no request body or API key" pass "checked the entry text"
else
  record AU-2 audit "the audit entry holds no request body or API key" fail "entry missing or holds request data"
fi
if [[ -n "${entry}" ]]; then
  jq . <<<"${entry}" >"${out_dir}/audit-entry.json"
fi

# ---- 8. Streaming and tool calls -------------------------------------------
stream_before=""
[[ "${model}" != mock ]] || stream_before="$(mock_hits stream)"
status="$(chat stream "${caller_key}" "$(jq -c '. + {stream: true}' <<<"${body}")" -N)"
events="$(tr -d '\r' <"${out_dir}/stream.json" | sed -n 's/^data: //p')"
chunks="$(printf '%s' "${events}" | grep -cv '^\[DONE\]$')"
streamed="$(printf '%s' "${events}" | grep -v '^\[DONE\]$' | jq -rj '.choices[0].delta.content? // empty' 2>/dev/null)"
if [[ "${status}" == 200 && "$(tail -1 <<<"${events}")" == "[DONE]" && ${chunks} -ge 2 ]] &&
  grep -qi '^content-type: *text/event-stream' "${out_dir}/stream.headers"; then
  if [[ "${model}" == mock ]]; then
    streamed_upstream="$(mock_hits_since stream "${stream_before}")"
    if [[ "${streamed}" != *"${email}"* && "${streamed}" == *"<EMAIL>"* ]]; then
      record MB-1 model-behaviour "a streamed request gets the reply in chunks" pass \
        "${chunks} chunks, model streamed ${streamed_upstream:-an unread number of} times, model saw: ${streamed}"
    else
      record MB-1 model-behaviour "a streamed request gets the reply in chunks" fail "model saw: ${streamed}"
    fi
  else
    record MB-1 model-behaviour "a streamed request gets the reply in chunks" judge \
      "${chunks} chunks, reply: $(head -c 120 <<<"${streamed}")"
  fi
else
  record MB-1 model-behaviour "a streamed request gets the reply in chunks" fail \
    "HTTP ${status}, ${chunks} chunks, see stream.json and stream.headers"
fi

if mock_only "MB-2"; then
  tool_body="$(jq -nc --arg m "${model_name}" '{model: $m, max_tokens: 60,
    messages: [{role: "user", content: "[e2e:tool] What is the weather in Singapore?"}],
    tools: [{type: "function", function: {name: "get_weather", description: "Current weather in a city",
      parameters: {type: "object", properties: {city: {type: "string"}}, required: ["city"]}}}]}')"
  status="$(chat tool "${caller_key}" "${tool_body}")"
  if [[ "${status}" == 200 ]] && jq -e '.choices[0].finish_reason == "tool_calls"
    and .choices[0].message.tool_calls[0].function.name == "get_weather"' "${out_dir}/tool.json" >/dev/null 2>&1; then
    record MB-2 model-behaviour "a tool call from the model reaches the caller" pass \
      "get_weather $(jq -r '.choices[0].message.tool_calls[0].function.arguments' "${out_dir}/tool.json")"
  else
    record MB-2 model-behaviour "a tool call from the model reaches the caller" fail \
      "HTTP ${status}: $(head -c 200 "${out_dir}/tool.json")"
  fi
fi

# ---- 9. Wrong and revoked API keys ----------------------------------------
status="$(chat wrong-key "e2e-wrong-key-${run_id}" "${body}")"
if [[ "${status}" == 401 || "${status}" == 403 ]]; then
  record RQ-3 request "a wrong API key is refused" pass "HTTP ${status}"
else
  record RQ-3 request "a wrong API key is refused" fail "HTTP ${status}"
fi
created+=(revoked-key)
revoke_key="$(as api-keys create "${surface}" --client-id "${revoke_client}")"
revoked_key_id="$(as api-keys list --agent-id "${surface}" -o json |
  jq -r --arg c "${revoke_client}" '[.[]? | select(.client_id == $c) | .key_id][0] // empty')"
if [[ -z "${revoke_key}" || -z "${revoked_key_id}" ]]; then
  record RQ-4 request "a revoked API key is refused" fail "could not create or find a second key"
else
  before="$(chat revoke-before "${revoke_key}" "${body}")"
  if as api-keys revoke "${revoked_key_id}" --agent-id "${surface}" --yes >/dev/null; then
    after="$(chat revoke-after "${revoke_key}" "${body}")"
    if [[ "${before}" == 200 && ("${after}" == 401 || "${after}" == 403) ]]; then
      record RQ-4 request "a revoked API key is refused" pass "HTTP ${before} before revoke, ${after} after"
    else
      record RQ-4 request "a revoked API key is refused" fail "HTTP ${before} before revoke, ${after} after"
    fi
  else
    record RQ-4 request "a revoked API key is refused" fail "revoke failed, see cli.log"
  fi
fi

# ---- 10. Deny policy -------------------------------------------------------
# Replaces the Rego source of the run's policy, keeping the rest of it.
set_policy() { # rego
  as policies get "${policy}" -o json | jq --arg r "$1" '.policy = $r' |
    as policies update "${policy}" --file - >/dev/null
}
echo_before=""
[[ "${model}" != mock ]] || echo_before="$(mock_hits echo)"
if set_policy $'package llm.policy\n\ndefault allow := false\n'; then
  status="$(chat deny "${caller_key}" "${body}")"
  # Only the mock counts its calls; with a real model they are not measured.
  if [[ "${model}" == mock ]]; then
    model_calls="$(mock_hits_since echo "${echo_before}")"
    calls_note="model called ${model_calls:-0} times"
    [[ "${model_calls}" != 0 ]] || calls_note="model not called"
  else
    model_calls=0
    calls_note="model calls not measured"
  fi
  if [[ -z "${model_calls}" ]]; then
    record PO-3 audit "a deny policy refuses the request" fail "HTTP ${status}, could not read the model call count"
  elif [[ "${status}" == 403 && ${model_calls} -eq 0 ]]; then
    record PO-3 audit "a deny policy refuses the request" pass "HTTP 403 $(error_code deny), ${calls_note}"
  elif [[ "${status}" == 4?? && ${model_calls} -eq 0 ]]; then
    record PO-3 audit "a deny policy refuses the request" judge "HTTP ${status} $(error_code deny), ${calls_note}"
  else
    record PO-3 audit "a deny policy refuses the request" fail "HTTP ${status}, ${calls_note}"
  fi
  denied="$(audit_decision deny)"
  if jq -e '.event.policy_decision.decision == "deny"' <<<"${denied}" >/dev/null 2>&1; then
    record AU-3 audit "the audit log records the deny" pass \
      "$(jq -r '.event.policy_decision | "\(.decision) by \(.policy_definition_id) via \(.caller_auth_method)"' <<<"${denied}")"
  else
    record AU-3 audit "the audit log records the deny" fail "no deny entry for ${surface}"
  fi
  if set_policy "$(<"${out_dir}/allow.rego")" &&
    [[ "$(chat allow-again "${caller_key}" "${body}")" == 200 ]]; then
    record PO-4 audit "the allow policy is put back and requests pass again" pass "HTTP 200"
  else
    record PO-4 audit "the allow policy is put back and requests pass again" fail \
      "HTTP $(cut -d' ' -f1 "${out_dir}/allow-again.status" 2>/dev/null), see cli.log"
  fi
else
  record PO-3 audit "a deny policy refuses the request" fail "policy update failed, see cli.log"
fi

# ---- 11. Model failures ----------------------------------------------------
# Failures feed the circuit breaker, so the breaker scenario runs last: once it
# opens, the surface refuses requests for its timeout.
if mock_only "MB-3 to MB-6"; then
  fail_body="$(chat_body "[e2e:fail] Say hello")"
  fail_before="$(mock_hits fail)"
  status="$(chat model-error "${caller_key}" "${fail_body}")"
  model_calls="$(mock_hits_since fail "${fail_before}")"
  answer="$(<"${out_dir}/model-error.json")"
  if [[ "${status}" == 502 && "$(error_code model-error)" == provider_error && "${answer}" != *"${caller_key}"* &&
    ${model_calls} -ge 1 ]]; then
    record MB-3 model-behaviour "a model error becomes a clean 502" pass "HTTP 502 provider_error, model called ${model_calls} times"
  else
    record MB-3 model-behaviour "a model error becomes a clean 502" fail \
      "HTTP ${status} $(error_code model-error), model called ${model_calls:-an unread number of} times"
  fi

  badjson_before="$(mock_hits badjson)"
  status="$(chat bad-json "${caller_key}" "$(chat_body "[e2e:badjson] Say hello")")"
  model_calls="$(mock_hits_since badjson "${badjson_before}")"
  if [[ "${status}" == 502 && ${model_calls} -ge 1 ]]; then
    record MB-4 model-behaviour "a model that sends broken JSON becomes a 502" pass \
      "HTTP 502 $(error_code bad-json), model called ${model_calls} times"
  else
    record MB-4 model-behaviour "a model that sends broken JSON becomes a 502" fail \
      "HTTP ${status} $(error_code bad-json), model called ${model_calls:-an unread number of} times"
  fi

  if as surfaces update "${surface}" --yes --set request_timeout_seconds=5 >/dev/null; then
    slow_before="$(mock_hits slow)"
    status="$(chat slow "${caller_key}" "$(chat_body "[e2e:slow] Say hello")" --max-time 40)"
    elapsed="$(cut -d' ' -f2 "${out_dir}/slow.status")"
    model_calls="$(mock_hits_since slow "${slow_before}")"
    if [[ "${status}" == 504 && "$(error_code slow)" == provider_timeout && ${model_calls} -ge 1 ]] &&
      awk -v e="${elapsed}" -v s="${slow_seconds}" 'BEGIN { exit !(e < s) }'; then
      record MB-5 model-behaviour "a slow model times out with 504" pass \
        "HTTP 504 provider_timeout after ${elapsed}s, model takes ${slow_seconds}s, model called ${model_calls} times"
    else
      record MB-5 model-behaviour "a slow model times out with 504" fail \
        "HTTP ${status} $(error_code slow) after ${elapsed}s, model called ${model_calls:-an unread number of} times"
    fi
  else
    record MB-5 model-behaviour "a slow model times out with 504" fail "could not set the request timeout, see cli.log"
  fi

  # Agent Stream only counts failures for a surface that sets circuit_breaker.
  if as surfaces update "${surface}" --yes \
    --set 'circuit_breaker={"failure_threshold":5,"timeout_seconds":60,"reset_timeout_seconds":30}' >/dev/null; then
    opened_after=""
    unread=""
    statuses=""
    for attempt in 1 2 3 4 5 6 7 8; do
      fail_before="$(mock_hits fail)"
      status="$(chat "breaker-${attempt}" "${caller_key}" "${fail_body}")"
      statuses+="${status} "
      model_calls="$(mock_hits_since fail "${fail_before}")"
      if [[ -z "${model_calls}" ]]; then
        unread=1
        break
      elif [[ ${model_calls} -eq 0 ]]; then
        opened_after=$((attempt - 1))
        break
      fi
    done
    if [[ -n "${unread}" ]]; then
      record MB-6 model-behaviour "repeated model errors open the circuit breaker" fail \
        "request ${attempt}: could not read the model call count (HTTP ${statuses% })"
    elif [[ "${opened_after}" == 5 ]]; then
      record MB-6 model-behaviour "repeated model errors open the circuit breaker" pass \
        "opened after ${opened_after} failures; the next request got HTTP ${status} $(error_code "breaker-${attempt}") without reaching the model"
    elif [[ -n "${opened_after}" ]]; then
      record MB-6 model-behaviour "repeated model errors open the circuit breaker" judge \
        "request ${attempt} did not reach the model after ${opened_after} failures, not the 5 the breaker is set to (HTTP ${statuses% })"
    else
      record MB-6 model-behaviour "repeated model errors open the circuit breaker" fail \
        "the model was called on all 8 requests (HTTP ${statuses% }); the breaker never opened"
    fi
  else
    record MB-6 model-behaviour "repeated model errors open the circuit breaker" fail "could not set circuit_breaker, see cli.log"
  fi
fi

# ---- 12. A provider that refuses the stored key ----------------------------
# A second surface on the real OpenAI API with a made-up stored key. OpenAI
# refuses it, and a provider can echo part of a refused key in its error, so
# the caller must get a 502 that holds no part of the key. This needs internet
# access to api.openai.com, but no OpenAI account.
fake_key="sk-e2efake$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 38)"
fake_endpoint="${AS_HOST}/llm/${fake_surface}/v1/chat/completions"
fake_caller_key=""
created+=(fake-secret)
if ! printf '%s' "${fake_key}" | as secrets create --name "E2E fake key ${run_id}" --secret-id "${fake_secret}" \
  --value-stdin --type ApiKey >/dev/null; then
  create_failed fake-secret
  record PR-3 provider "a refused stored key does not reach the caller" fail \
    "could not create the secret ${fake_secret}, see cli.log"
else
  created+=(fake-surface)
  if ! as surfaces create --id "${fake_surface}" --name "E2E fake key ${run_id}" \
    --set pipe_type.type=llm \
    --set pipe_type.provider.provider_type=openai \
    --set pipe_type.provider.model=gpt-4o-mini \
    --set "pipe_type.provider.api_key_secret=${fake_secret}" \
    --set "route=/llm/${fake_surface}" \
    --set "source_auth={\"type\":\"api_key_provider\",\"agent_id\":\"${fake_surface}\",\"extraction\":{\"source\":\"http_header\",\"field\":\"X-API-Key\"}}" \
    >/dev/null; then
    create_failed fake-surface
    record PR-3 provider "a refused stored key does not reach the caller" fail \
      "could not create the surface ${fake_surface}, see cli.log"
  else
    created+=(fake-key)
    fake_caller_key="$(as api-keys create "${fake_surface}" --client-id "${fake_surface}")"
  fi
fi
if [[ -n "${fake_caller_key}" ]]; then
  status="$(endpoint="${fake_endpoint}" \
    chat fake-key "${fake_caller_key}" "$(jq -nc '{model: "gpt-4o-mini", messages: [{role: "user", content: "hi"}]}')")"
  upstream="$(jq -r '.error.upstream_status // empty' "${out_dir}/fake-key.json" 2>/dev/null)"
  # The whole message is matched below; only the printed detail is cut short.
  fake_message_full="$(jq -r '.error.message // empty' "${out_dir}/fake-key.json" 2>/dev/null)"
  fake_message="$(printf '%s\n' "${fake_message_full}" | cut -c1-90)"
  # Parts of the random tail, compared in the shell so the key is never an argument.
  fake_reply="$(cat "${out_dir}/fake-key.json" 2>/dev/null)"
  if [[ "${fake_reply}" == *"${fake_key:10:8}"* || "${fake_reply}" == *"${fake_key: -4}"* ]]; then
    record PR-3 provider "a refused stored key does not reach the caller" fail "HTTP ${status}: the reply holds part of the key"
  elif [[ "${status}" == 502 && "${upstream}" == 401 ]]; then
    record PR-3 provider "a refused stored key does not reach the caller" pass \
      "HTTP 502, OpenAI answered 401, reply: ${fake_message}"
  # curl got no answer within its time limit (status 000), so Agent Stream may
  # still have been trying to reach OpenAI.
  elif [[ "${status}" == 000 ]]; then
    record PR-3 provider "a refused stored key does not reach the caller" judge \
      "no answer from Agent Stream within 60 seconds (curl status 000), so it may not have reached api.openai.com"
  # Agent Stream never reached OpenAI: no upstream status, and either the
  # request could not be sent (a 502 whose message holds the HTTP client's
  # "error sending request") or it timed out (504 provider_timeout).
  elif [[ -z "${upstream}" ]] &&
    { [[ "${status}" == 502 && "${fake_message_full}" == *"error sending request"* ]] ||
      [[ "${status}" == 504 && "$(error_code fake-key)" == provider_timeout ]]; }; then
    record PR-3 provider "a refused stored key does not reach the caller" judge \
      "HTTP ${status}, Agent Stream could not reach api.openai.com: ${fake_message}"
  else
    record PR-3 provider "a refused stored key does not reach the caller" fail \
      "HTTP ${status}, upstream ${upstream:-none}, not a 502 with upstream_status 401; see fake-key.json"
  fi
elif [[ " ${created[*]} " == *" fake-key "* ]]; then
  record PR-3 provider "a refused stored key does not reach the caller" fail \
    "could not create an API key for ${fake_surface}, see cli.log"
fi

echo "--- ${failures} failed, ${judges} need a person to read"
[[ ${failures} -eq 0 ]]
