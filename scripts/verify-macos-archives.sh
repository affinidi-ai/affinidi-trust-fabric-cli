#!/usr/bin/env bash
# Checks both macOS archives of one release before their hashes go in the
# Homebrew cask, for example `scripts/verify-macos-archives.sh 0.2.0 dist`,
# where dist holds the release's SHA256SUMS and both macOS archives. Run by
# .github/workflows/homebrew-tap.yaml before scripts/homebrew-cask.sh.
#
# Anyone with write access can swap an archive and its SHA256SUMS line, so
# the hash alone proves nothing. Each archive must have a GitHub artifact
# attestation that the run of .github/workflows/release.yaml for the tag
# v<version> of this repository made on a GitHub-hosted runner, and that
# attestation must list the archive under its own name with its sha256. Its
# SHA256SUMS line must be that sha256 too. The attestation is signed outside
# the release, so editing the release can't forge it. A missing archive, a
# missing or wrong attestation, or a SHA256SUMS line that doesn't match stops
# the script and names the archive.
set -euo pipefail

repo="affinidi-ai/affinidi-trust-fabric-cli"

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <X.Y.Z> <dir>" >&2
  exit 2
fi
version="$1"
dir="$2"
if ! [[ "${version}" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "error: the version must look like 1.2.3, got '${version}'" >&2
  exit 1
fi
sums="${dir}/SHA256SUMS"
if [ ! -s "${sums}" ]; then
  echo "error: ${sums} is missing or empty" >&2
  exit 1
fi

if command -v sha256sum > /dev/null 2>&1; then
  hash_tool=(sha256sum)
else
  hash_tool=(shasum -a 256)
fi

# The workflow that signed the attestation, pinned to the release's tag, so an
# attestation made by a run on a branch or another tag doesn't count.
signer="https://github.com/${repo}/.github/workflows/release.yaml@refs/tags/v${version}"

for target in aarch64-apple-darwin x86_64-apple-darwin; do
  name="fabric-${version}-${target}.tar.gz"
  archive="${dir}/${name}"
  if [ ! -f "${archive}" ]; then
    echo "error: ${archive} is missing" >&2
    exit 1
  fi
  actual="$("${hash_tool[@]}" < "${archive}" | awk '{ print $1 }')"
  # gh finds the attestations by the archive's sha256 alone and prints each
  # archive they list as `<sha256>  <name>`. One attestation lists both macOS
  # archives, so the Intel archive uploaded under the Apple silicon name would
  # pass unless its own name is checked too.
  if ! subjects="$(gh attestation verify "${archive}" --repo "${repo}" --cert-identity "${signer}" \
    --deny-self-hosted-runners --format json \
    --jq '.[].verificationResult.statement.subject[] | "\(.digest.sha256)  \(.name)"')"; then
    echo "error: gh couldn't verify an attestation of ${name} from ${signer}; see gh's error above" >&2
    echo "If v${version} was released before the release workflow attested the macOS archives, it has none and is already in the tap. Otherwise, fix the cause of gh's error and run this again." >&2
    exit 1
  fi
  if ! grep -qxF "${actual}  ${name}" <<< "${subjects}"; then
    echo "error: the attestation from ${signer} doesn't list ${name} with its sha256 ${actual}" >&2
    exit 1
  fi
  expected="$(awk -v name="${name}" '$2 == name { print $1 }' "${sums}")"
  if [ -z "${expected}" ]; then
    echo "error: ${sums} has no line for ${name}" >&2
    exit 1
  fi
  if ! [[ "${expected}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: ${sums} doesn't hold one sha256 for ${name}" >&2
    exit 1
  fi
  if [ "${actual}" != "${expected}" ]; then
    echo "error: ${name} has sha256 ${actual}, but ${sums} says ${expected}" >&2
    exit 1
  fi
  echo "${name}: attestation and sha256 verified"
done
