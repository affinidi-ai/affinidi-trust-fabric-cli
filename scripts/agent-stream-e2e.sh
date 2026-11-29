#!/usr/bin/env bash
# Runs the Agent Stream quickstart end to end with a built `fabric` binary
# against a real Agent Stream: sign in, create an LLM provider, create a
# surface with a prompt guard guardrail, send it requests, and read the audit
# entry a request left. It also checks that an Agent Gateway command aimed at
# the Agent Stream is refused. Every record it creates carries the run id and
# is deleted again on exit, and the audit settings are put back.
#
# Not run by CI: it needs a running Agent Stream and writes to it.
#
# Settings (environment):
#   AS_HOST          Agent Stream address, for example https://localhost:8624 (required)
#   AS_TOKEN_FILE    file holding an access token (aspat_...) for an account that can
#                    manage surfaces, secrets, policies, settings, and the Model catalog
#   AS_TEST_TOKEN_FILE  instead of AS_TOKEN_FILE, for a local debug Agent Stream started
#                    with AS_TEST_MODE=true: the file holding its AS_TEST_TOKEN. The
#                    script signs in through the debug test sign-in route, then creates
#                    a one-day access token with the CLI and revokes it on exit
#   MODEL            mock (default) or openai
#   MOCK_PORT        port for scripts/e2e/mock-llm.py with MODEL=mock (default 18999).
#                    Agent Stream refuses loopback upstreams, so a debug Agent Stream
#                    must list both http://127.0.0.1:PORT and
#                    http://127.0.0.1:PORT/v1/chat/completions in
#                    AS_TEST_SERVICE_ENDPOINT_ALLOWLIST
#   OPENAI_KEY_FILE  file holding an OpenAI API key with MODEL=openai
#                    (default ~/.config/fabric-e2e/openai.key)
#   OPENAI_MODEL     model with MODEL=openai (default gpt-4o-mini)
#   FABRIC_BIN       the binary under test (default target/debug/fabric)
#   OUT_DIR          where results.tsv and step logs go (default target/e2e/RUN_ID)
#
# Sign-in saves a connection named after the run id in the real CLI
# configuration and OS credential store, as a user's login does. On exit the
# script logs it out and makes the connection that was current before the run
# current again.
#
# Tokens and keys are kept in shell variables and passed on standard input or
# in FABRIC_TOKEN, never as arguments or in the logs.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${AS_HOST:?set AS_HOST to the Agent Stream address}"
model="${MODEL:-mock}"
mock_port="${MOCK_PORT:-18999}"
openai_key_file="${OPENAI_KEY_FILE:-${HOME}/.config/fabric-e2e/openai.key}"
openai_model="${OPENAI_MODEL:-gpt-4o-mini}"
fabric="${FABRIC_BIN:-${root}/target/debug/fabric}"
run_id="e2e-$(date -u +%Y%m%d%H%M%S)"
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

mkdir -p "${out_dir}"
umask 077
printf 'id\tcapability\tscenario\tresult\tdetail\n' >"${results}"
failures=0

connection="${run_id}"
surface="${run_id}"
policy="${run_id}-allow"
secret="${run_id}-model-key"
provider="${run_id}-mock"
session=""
access_token=""
minted_token_id=""
mock_pid=""
previous_connection=""
created=()

record() { # id capability scenario result(pass|fail|judge) detail
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >>"${results}"
  printf '%-6s %-5s %s: %s\n' "$1" "$4" "$3" "$5"
  [[ "$4" == "fail" ]] && failures=$((failures + 1))
  return 0
}

# Runs the CLI on the saved connection; stdout to the caller, stderr to the step log.
as() { "${fabric}" agent-stream -c "${connection}" "$@" 2>>"${out_dir}/cli.log"; }

cleanup() {
  set +e
  echo "--- cleanup"
  local item
  for ((i = ${#created[@]} - 1; i >= 0; i--)); do
    item="${created[i]}"
    case "${item}" in
      surface) as surfaces delete "${surface}" >/dev/null ;;
      policy) as policies delete "${policy}" --yes >/dev/null ;;
      secret) as secrets delete "${secret}" >/dev/null ;;
      provider) as providers delete "${provider}" </dev/null >/dev/null ;;
      settings)
        jq '{audit_enabled, audit_categories}' "${out_dir}/settings-before.json" |
          as settings set --file - >/dev/null 2>&1
        ;;
      login)
        if [[ -n "${minted_token_id}" ]]; then
          as tokens revoke "${minted_token_id}" --yes >/dev/null &&
            echo "revoked access token ${minted_token_id}"
        elif [[ -n "${session}" ]]; then
          echo "could not find the access token ${run_id} to revoke it" >&2
        fi
        as logout >/dev/null
        if [[ -n "${previous_connection}" ]]; then
          "${fabric}" agent-stream config use "${previous_connection}" >/dev/null 2>&1
        fi
        ;;
    esac
    echo "removed ${item}"
  done
  [[ -n "${mock_pid}" ]] && kill "${mock_pid}" 2>/dev/null
  echo "results: ${results}"
}
trap cleanup EXIT

echo "run ${run_id} against ${AS_HOST} with model ${model}; binary $("${fabric}" --version)"

# ---- Get an access token -------------------------------------------------
if [[ -n "${AS_TOKEN_FILE:-}" ]]; then
  access_token="$(tr -d '[:space:]' <"${AS_TOKEN_FILE}")"
elif [[ -n "${AS_TEST_TOKEN_FILE:-}" ]]; then
  session="$(curl -sS --max-time 20 -X POST "${AS_HOST}/api/internal/test-support/auth/login" \
    -H "X-Test-Token: $(tr -d '[:space:]' <"${AS_TEST_TOKEN_FILE}")" \
    -H 'content-type: application/json' -d "{\"username\":\"${run_id}\"}" | jq -r '.session_token // empty')"
  [[ -n "${session}" ]] || { echo "the debug test sign-in gave no session; is AS_TEST_MODE on?" >&2; exit 1; }
  expires="$(date -u -v+1d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)"
  access_token="$(FABRIC_HOST="${AS_HOST}" FABRIC_TOKEN="${session}" "${fabric}" agent-stream tokens create \
    --name "${run_id}" --description "end-to-end run" --full-role --expires-at "${expires}" 2>>"${out_dir}/cli.log")"
else
  echo "set AS_TOKEN_FILE or AS_TEST_TOKEN_FILE" >&2
  exit 2
fi
[[ "${access_token}" == aspat_* ]] || { echo "no access token (aspat_...) to sign in with" >&2; exit 1; }

# ---- 1. Sign in ----------------------------------------------------------
previous_connection="$("${fabric}" agent-stream config list -o json 2>/dev/null |
  jq -r '(.[]? | select(.current == true) | .name) // empty' | head -1)"
if printf '%s' "${access_token}" |
  "${fabric}" agent-stream -c "${connection}" login --host "${AS_HOST}" --token-stdin \
    >"${out_dir}/login.out" 2>>"${out_dir}/cli.log"; then
  created+=(login)
  record SI-1 sign-in "login with an access token on stdin" pass "connection ${connection} saved"
else
  record SI-1 sign-in "login with an access token on stdin" fail "see cli.log"
  exit 1
fi
if [[ -n "${session}" ]]; then
  minted_token_id="$(as tokens list -o json | jq -r --arg n "${run_id}" \
    '[.access_tokens[] | select(.name == $n) | .id][0] // empty')"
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
check_refused WP-1 "Agent Gateway command with an aspat_ token is refused" "${access_token}"
if [[ -n "${session}" ]]; then
  check_refused WP-2 "Agent Gateway command with a session token at an Agent Stream host is refused" "${session}"
fi

# ---- 3. LLM provider -------------------------------------------------------
if [[ "${model}" == mock ]]; then
  python3 -I "${root}/scripts/e2e/mock-llm.py" "${mock_port}" 2>"${out_dir}/mock-llm.log" &
  mock_pid=$!
  for _ in $(seq 1 25); do
    curl -sf "http://127.0.0.1:${mock_port}/v1/models" >/dev/null && break
    sleep 0.2
  done
  # The catalog only takes a public base URL; the surface points at the mock.
  if as providers create --id "${provider}" --name "E2E mock ${run_id}" \
    --base-url https://example.com --api-schema openai >/dev/null; then
    created+=(provider)
    if as providers get "${provider}" -o json | jq -e '.api_schema == "openai"' >/dev/null; then
      record PR-1 provider "create a custom LLM provider in the Model catalog" pass "${provider}"
    else
      record PR-1 provider "create a custom LLM provider in the Model catalog" fail "get did not return it"
    fi
  else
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
if printf '%s' "${model_key}" | as secrets create --name "E2E ${run_id}" --secret-id "${secret}" \
  --value-stdin --type ApiKey >/dev/null; then
  created+=(secret)
  record PR-2 provider "save the model key as a secret" pass "${secret}"
else
  record PR-2 provider "save the model key as a secret" fail "see cli.log"
fi

# ---- 4. Policy and audit settings ------------------------------------------
printf 'package llm.policy\n\ndefault allow := true\n' >"${out_dir}/allow.rego"
if as policies create --id "${policy}" --name "E2E allow ${run_id}" --policy-type llm \
  --policy-file "${out_dir}/allow.rego" >/dev/null; then
  created+=(policy)
  record PO-1 audit "create an allow-all LLM policy" pass "${policy}"
else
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
if as surfaces create --id "${surface}" --name "E2E ${run_id}" \
  --set pipe_type.type=llm \
  --set "pipe_type.provider.provider_type=${provider_type}" \
  --set "pipe_type.provider.model=${model_name}" \
  --set "pipe_type.provider.api_key_secret=${secret}" \
  "${provider_sets[@]}" \
  --set "route=/llm/${surface}" \
  --set "opa_policy={\"enabled\":true,\"policy_definition_id\":\"${policy}\"}" \
  --set "source_auth={\"type\":\"api_key_provider\",\"agent_id\":\"${surface}\",\"extraction\":{\"source\":\"http_header\",\"field\":\"X-API-Key\"}}" \
  >/dev/null; then
  created+=(surface)
  record SU-1 surface "create an LLM surface with a policy and caller keys" pass "/llm/${surface}"
else
  record SU-1 surface "create an LLM surface with a policy and caller keys" fail "see cli.log"
  exit 1
fi
caller_key="$(as api-keys create "${surface}" --client-id "${surface}")"
if [[ -n "${caller_key}" ]]; then
  record SU-2 surface "create a caller API key" pass "key printed once, length ${#caller_key}"
else
  record SU-2 surface "create a caller API key" fail "no key"
fi
if as surfaces add-feature "${surface}" prompt-guard \
  --json '{"enabled":true,"request":[{"regex":{"action":"mask","rules":[{"builtin":"email"}]}}]}' >/dev/null &&
  as surfaces features "${surface}" -o json | jq -e 'tostring | test("prompt.guard")' >/dev/null; then
  record GR-1 guardrail "add a prompt guard that masks email addresses" pass "features lists prompt-guard"
else
  record GR-1 guardrail "add a prompt guard that masks email addresses" fail "see cli.log"
fi

# ---- 6. Requests -----------------------------------------------------------
endpoint="${AS_HOST}/llm/${surface}/v1/chat/completions"
email="jane@example.com"
body="$(jq -nc --arg m "${model_name}" --arg e "${email}" \
  '{model: $m, max_tokens: 60, messages: [{role: "user", content: ("Repeat this text exactly, nothing else: Write one line to " + $e)}]}')"
status="$(curl -sS --max-time 60 -o "${out_dir}/reply.json" -w '%{http_code}' "${endpoint}" \
  -H 'content-type: application/json' -H "X-API-Key: ${caller_key}" -d "${body}")"
reply="$(jq -r '.choices[0].message.content // empty' "${out_dir}/reply.json" 2>/dev/null)"
if [[ "${status}" == 200 && -n "${reply}" ]]; then
  record RQ-1 request "a request with the caller key gets a model reply" pass "HTTP 200"
else
  record RQ-1 request "a request with the caller key gets a model reply" fail "HTTP ${status}: $(head -c 200 "${out_dir}/reply.json")"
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
  record RQ-2 request "a request without a caller key is refused" pass "HTTP ${status}"
else
  record RQ-2 request "a request without a caller key is refused" fail "HTTP ${status}"
fi

# ---- 7. Audit entry --------------------------------------------------------
entry="$(as audit list --category policy_decision --scope pipe --limit 5 -o json |
  jq -c --arg s "${surface}" '[.events[] | select(.surface_id == $s)][0] // empty')"
if jq -e '.event.policy_decision.decision == "allow"' <<<"${entry}" >/dev/null 2>&1; then
  record AU-1 audit "read the policy decision the request left" pass \
    "$(jq -r '.event.policy_decision | "\(.decision) by \(.policy_definition_id) via \(.caller_auth_method)"' <<<"${entry}")"
else
  record AU-1 audit "read the policy decision the request left" fail "no allow entry for ${surface}"
fi
if [[ -n "${entry}" && "${entry}" != *"${email}"* && "${entry}" != *"${caller_key}"* ]]; then
  record AU-2 audit "the audit entry holds no request body or caller key" pass "checked the entry text"
else
  record AU-2 audit "the audit entry holds no request body or caller key" fail "entry missing or holds request data"
fi
if [[ -n "${entry}" ]]; then
  jq . <<<"${entry}" >"${out_dir}/audit-entry.json"
fi

echo "--- ${failures} failed"
[[ ${failures} -eq 0 ]]
