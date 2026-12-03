# Presign the image's files for the hosts, then start the upgrade through
# the environment's harness with teammates_admin and wait while its upgrade
# pass carries it out. The CLI holds only that environment's internal API
# key: no database or AWS access.
set -euo pipefail

fail() {
  echo "::error::$1"
  exit 1
}

[ "$GITHUB_REF" = refs/heads/main ] || fail "dispatch the rollout from main"
case "$ENVIRONMENT" in
  dev) doppler_config=dev ;;
  prod) doppler_config=prd ;;
  *) fail "environment must be dev or prod" ;;
esac
bin="$CLI_DIR/teammates_admin"
[[ ${CLI_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || fail "the rollout CLI checksum is missing or invalid"
printf '%s  %s\n' "$CLI_SHA256" "$bin" | sha256sum --check --strict - \
  || fail "the rollout CLI checksum could not be verified"
# Artifact downloads discard executable permissions.
chmod +x "$bin"
command -v jq >/dev/null || fail "jq is missing on this runner"
[ -n "${AGENT_HARNESS_DOPPLER_TOKEN:-}" ] \
  || fail "the GitHub environment has no AGENT_HARNESS_DOPPLER_TOKEN"

[[ "${NIX_CACHE_URL:-}" =~ ^s3://([a-z0-9.-]+)\?(.*&)?region=([a-z0-9-]+) ]] \
  || fail "the NIX_CACHE_URL repository variable is not an s3:// URL with a region"
bucket=${BASH_REMATCH[1]}
region=${BASH_REMATCH[3]}
prefix="firecracker-images/$IMAGE_VERSION"
files="$FILES_DIR/files.json"
[ -s "$files" ] || fail "the build job's digests are missing"
# shellcheck disable=SC2016 # $source_sha is jq's, not the shell's
jq -e --arg source_sha "$SOURCE_SHA" '.source_sha == $source_sha' "$files" >/dev/null \
  || fail "files.json has a different source commit"

# The runner's own temp directory: emptied at the start of every job, so a
# job killed before its trap still leaves nothing for the next one.
secrets=$(mktemp -d "$RUNNER_TEMP/rollout.XXXXXX")
chmod 700 "$secrets"
trap 'rm -rf "$secrets"' EXIT

# Six hours: the hosts download within the staging step; the harness drops
# the URLs once the image is staged.
sources='[]'
for name in vmlinux rootfs.ext4 boot_args; do
  # Named by its contents, as the build job uploaded it.
  # shellcheck disable=SC2016 # $name is jq's, not the shell's
  sha256=$(jq -r --arg name "$name" '.files[] | select(.name == $name) | .sha256' "$files")
  [[ $sha256 =~ ^[0-9a-f]{64}$ ]] || fail "files.json has no SHA-256 for $name"
  url=$(AWS_DEFAULT_REGION=$region aws s3 presign --expires-in 21600 "s3://$bucket/$prefix/$sha256-$name.zst")
  echo "::add-mask::$url"
  sources=$(jq --arg name "$name" --arg url "$url" --slurpfile files "$files" \
    '. + [{file: ($files[0].files[] | select(.name == $name)), url: $url}]' <<<"$sources")
done
jq -n --arg image "$IMAGE_VERSION" --argjson sources "$sources" \
  '{image: $image, sources: $sources}' >"$secrets/manifest.json"

# The environment's harness internal API key, from its own Doppler config.
curl --fail --silent --show-error --retry 3 \
  --header "Authorization: Bearer $AGENT_HARNESS_DOPPLER_TOKEN" \
  "https://api.doppler.com/v3/configs/config/secrets/download?project=agent-harness-service&config=$doppler_config&format=json&secrets=INTERNAL_API_KEY" \
  >"$secrets/harness.json"
internal_api_key=$(jq -er '.INTERNAL_API_KEY | strings | select(length > 0)' "$secrets/harness.json")
echo "::add-mask::$internal_api_key"

# No computers: the upgrade only stages the image and its goldens.
computers=()
count=0
if [ -n "$COMPUTERS" ]; then
  computers=(--computers "$COMPUTERS")
  count=$(tr ',' '\n' <<<"$COMPUTERS" | wc -l)
fi
# Idle wait, plus staging and goldens (the upgrade's two hours of grace),
# plus per computer a replacement and a reconnect window; the harness
# carries on if this job stops waiting.
timeout=$((IDLE_WAIT_MINUTES + 120 + count * (RECONNECT_TIMEOUT_MINUTES + 5)))
# Under the job's 360 minutes, so the cleanup above runs.
if [ "$timeout" -gt 300 ]; then timeout=300; fi

# The dispatch and the GitHub environment's reviewers are the confirmation.
env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AGENT_HARNESS_DOPPLER_TOKEN \
  ENVIRONMENT="$ENVIRONMENT" INTERNAL_API_KEY="$internal_api_key" \
  "$bin" images upgrade --version "$IMAGE_VERSION" --manifest "$secrets/manifest.json" \
  "${computers[@]}" --batch-size "$BATCH_SIZE" \
  --idle-wait-minutes "$IDLE_WAIT_MINUTES" --reconnect-timeout-minutes "$RECONNECT_TIMEOUT_MINUTES" \
  --created-by "$RUN_URL" --yes --wait --timeout-minutes "$timeout" \
  | tee -a "$GITHUB_STEP_SUMMARY"
