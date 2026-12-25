#!/usr/bin/env bash
# Runs upload.sh against a mock nanobom and checks exit codes, outputs, annotations and the job
# summary. Needs bash, curl, jq and python3.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
port="${MOCK_PORT:-18765}"
python3 "$root/tests/mock_nanobom.py" "$port" "$work/requests.jsonl" &
mock=$!
trap 'kill $mock 2> /dev/null; rm -rf "$work"' EXIT
for _ in $(seq 50); do
  curl --silent --output /dev/null "http://127.0.0.1:$port/" && break
  sleep 0.1
done

printf '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}' > "$work/sbom.json"
failures=0

# run PROJECT [VAR=VALUE…]: runs upload.sh with fresh output files; sets $code, $out, $log, $summary.
run() {
  local project="$1"
  shift
  : > "$work/output" && : > "$work/summary"
  log="$(
    env GITHUB_OUTPUT="$work/output" GITHUB_STEP_SUMMARY="$work/summary" \
      NANOBOM_URL="http://127.0.0.1:$port/" NANOBOM_TOKEN="nanobom_secret" \
      NANOBOM_ORGANIZATION="acme" NANOBOM_PROJECT="$project" NANOBOM_SBOM="$work/sbom.json" \
      NANOBOM_SOURCE_COMMIT="abc123" NANOBOM_IMAGE_TAG="" NANOBOM_FAIL_ON="" NANOBOM_WAIT="true" \
      "$@" "$root/upload.sh" 2>&1
  )"
  code=$?
  out="$(cat "$work/output")"
  summary="$(cat "$work/summary")"
}

check() {
  local description="$1"
  shift
  if "$@"; then
    echo "ok   $description"
  else
    echo "FAIL $description"
    echo "     log: $log"
    failures=$((failures + 1))
  fi
}
contains() { [[ "$1" == *"$2"* ]]; }
lacks() { [[ "$1" != *"$2"* ]]; }
last_request() { tail -n 1 "$work/requests.jsonl" | jq --raw-output "$1"; }

run passing
check "a passing upload succeeds" test "$code" -eq 0
check "it sends the token" test "$(last_request .authorization)" = "Bearer nanobom_secret"
check "it sends JSON" test "$(last_request .content_type)" = "application/json"
check "it asks to wait" test "$(last_request .query.wait)" = "true"
check "it sends the commit" test "$(last_request .query.source_commit)" = "abc123"
check "it sends no empty parameter" test "$(last_request '.query | has("image_tag") or has("fail_on") or has("version") or has("latest") or has("minimum_quality") or has("quality_profile")')" = "false"
check "outputs the status" contains "$out" "http-status=201"
check "outputs the evaluation" contains "$out" "evaluation-status=succeeded"
check "outputs the counts" contains "$out" "medium=1"
check "outputs the project URL" contains "$out" "project-url=http://127.0.0.1:$port/organizations/acme/projects/passing"
check "summarizes the findings" contains "$summary" "[GHSA-medium]("
check "summarizes the counts" contains "$summary" "| 0 | 0 | 1 | 0 | 0 | 0 |"

run passing NANOBOM_VERSION="release/2.4+lts" NANOBOM_LATEST=" False "
check "a versioned upload succeeds" test "$code" -eq 0
check "it sends the version" test "$(last_request .query.version)" = "release/2.4+lts"
check "it sends latest normalized" test "$(last_request .query.latest)" = "false"
check "it names the version in the summary" contains "$summary" "version \`release/2.4+lts\`"

run passing NANOBOM_LATEST=maybe
check "an invalid latest fails" test "$code" -ne 0
check "it explains latest" contains "$log" "latest must be true or false"

run gated NANOBOM_FAIL_ON=" High "
check "a gated upload fails" test "$code" -ne 0
check "it sends fail_on normalized" test "$(last_request .query.fail_on)" = "high"
check "it does not send wait with fail_on" test "$(last_request '.query | has("wait")')" = "false"
check "it reports the server's error" contains "$log" "::error title=nanobom::2 open findings at or above high"
check "it annotates the critical finding" contains "$log" "::error title=CVE-2021-44228 in pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1::critical, known exploited"
check "it annotates the high finding" contains "$log" "::error title=GHSA-high in pkg:npm/lodash@4.17.20::high"
check "it does not annotate the medium finding" lacks "$log" "GHSA-medium in"
check "outputs known exploited" contains "$out" "known-exploited=1"
check "summarizes the error" contains "$summary" "**2 open findings at or above high**"

run gated NANOBOM_FAIL_ON=exploited
check "exploited annotates the exploited finding" contains "$log" "CVE-2021-44228 in"
check "exploited does not annotate the others" lacks "$log" "GHSA-high in"

run licensed NANOBOM_FAIL_ON="High, License"
check "a license gate fails" test "$code" -ne 0
check "it sends the list normalized" test "$(last_request .query.fail_on)" = "high,license"
check "the list annotates the high finding" contains "$log" "::error title=GHSA-high in pkg:npm/lodash@4.17.20::high"
check "the list does not annotate the medium finding" lacks "$log" "GHSA-medium in"
check "it annotates the forbidden license" contains "$log" "::error title=Forbidden license in pkg:npm/copyleft@2.0.0::MIT AND AGPL-3.0-only (AGPL-3.0-only)"
check "it does not annotate a warned license" lacks "$log" "license in pkg:npm/mystery"
check "outputs the forbidden licenses" contains "$out" "forbidden-licenses=1"
check "outputs the warned licenses" contains "$out" "warned-licenses=1"
check "summarizes the license policy" contains "$summary" "License policy: **1** forbidden, **1** warned."
check "summarizes an unknown license" contains "$summary" "| \`pkg:npm/mystery@1.0.0\` | \`unknown\` | warn |"

run licensed NANOBOM_FAIL_ON=license
check "license alone annotates the license" contains "$log" "Forbidden license in pkg:npm/copyleft"
check "license alone annotates no finding" lacks "$log" "GHSA-high in"

run gated NANOBOM_FAIL_ON=critical,exploited
check "a list of a severity and exploited annotates the exploited finding" contains "$log" "CVE-2021-44228 in"
check "it does not annotate below the threshold" lacks "$log" "GHSA-high in"

run passing
check "no license outputs without a policy" contains "$out" "forbidden-licenses="$'\n'

run good NANOBOM_MINIMUM_QUALITY=80 NANOBOM_QUALITY_PROFILE=" TR-03183 "
check "an SBOM above the minimum quality succeeds" test "$code" -eq 0
check "it sends the minimum quality" test "$(last_request .query.minimum_quality)" = "80"
check "it sends the profile normalized" test "$(last_request .query.quality_profile)" = "tr_03183"
check "it still asks to wait" test "$(last_request .query.wait)" = "true"
check "summarizes the quality" contains "$summary" "SBOM quality: **90** minimum_elements, **85** tr_03183."

run poor NANOBOM_FAIL_ON=high NANOBOM_MINIMUM_QUALITY=80
check "an SBOM below the minimum quality fails" test "$code" -ne 0
check "it reports the scores of the server's error" contains "$log" "::error title=nanobom::the minimum_elements quality score is 50, below the minimum 80"
check "the reason is the first annotation" test "$(grep --max-count=1 '^::error' <<< "$log")" = "::error title=nanobom::the minimum_elements quality score is 50, below the minimum 80"
check "it annotates the missing check" contains "$log" "::error title=Missing in the SBOM: sbom_author::0 of 1"
check "it annotates no check that is met" lacks "$log" "component_name"
check "it annotates no check of another profile" lacks "$log" "component_hash_sha512"
check "it annotates no finding below the threshold" lacks "$log" "GHSA-medium in"

run poor NANOBOM_MINIMUM_QUALITY=80 NANOBOM_QUALITY_PROFILE=tr_03183
check "it annotates the missing check of the profile given" contains "$log" "::error title=Missing in the SBOM: component_hash_sha512::12 of 42"
check "it annotates no check of the default profile" lacks "$log" "sbom_author"

run poor-late NANOBOM_FAIL_ON=high NANOBOM_MINIMUM_QUALITY=80
check "it does not annotate the findings of an earlier run" lacks "$log" "GHSA-earlier in"

run empty NANOBOM_MINIMUM_QUALITY=80
check "an SBOM without components fails with the reason" contains "$log" "::error title=nanobom::the SBOM lists no component"
check "it annotates the missing checks whatever the score" contains "$log" "Missing in the SBOM: sbom_author"

run good-gated NANOBOM_FAIL_ON=high NANOBOM_MINIMUM_QUALITY=80
check "a threshold crossed with enough quality annotates the finding" contains "$log" "GHSA-high in"
check "it annotates no missing check" lacks "$log" "Missing in the SBOM"

run plain NANOBOM_MINIMUM_QUALITY=80
check "a server that does not check the quality fails the job" test "$code" -ne 0
check "it explains the server's version" contains "$log" "does not check the quality"

run incomplete NANOBOM_FAIL_ON=critical NANOBOM_MINIMUM_QUALITY=80
check "a 503 keeps the server's reason" contains "$log" "::error title=nanobom::the evaluation did not complete"

for value in 101 -1 60% 6.5; do
  run passing NANOBOM_MINIMUM_QUALITY="$value"
  check "the minimum quality $value fails" test "$code" -ne 0
  check "it explains the minimum quality $value" contains "$log" "minimum-quality must be a whole number from 0 to 100"
done
run passing NANOBOM_QUALITY_PROFILE=tr_03183
check "a profile without a minimum fails" contains "$log" "quality-profile needs minimum-quality"

run incomplete NANOBOM_FAIL_ON=critical
check "an incomplete evaluation fails" test "$code" -ne 0
check "it says why" contains "$log" "the evaluation did not complete"
check "outputs timed_out" contains "$out" "evaluation-status=timed_out"

run plain NANOBOM_WAIT=false
check "an upload without wait succeeds" test "$code" -eq 0
check "it does not ask to wait" test "$(last_request '.query | has("wait")')" = "false"
check "it warns about components without package URL" contains "$log" "3 components have no package URL"
check "no evaluation output" contains "$out" "evaluation-status="$'\n'

run refused
check "a refused token fails" test "$code" -ne 0
check "it explains the refusal" contains "$log" "the upload token was refused (401)"

run missing
check "an unknown project fails" test "$code" -ne 0
check "it names the project" contains "$log" "acme/missing (404)"

run passing NANOBOM_WAIT=maybe
check "an invalid wait fails before uploading" test "$code" -ne 0

run "My.Project"
check "the project URL is lower-cased" contains "$out" "/projects/my.project"

run passing NANOBOM_SUMMARY=false
check "no summary when disabled" test -z "$summary"

run passing NANOBOM_SBOM="$work/absent.json"
check "a missing SBOM fails" contains "$log" "SBOM not found"

if ((failures > 0)); then
  echo "$failures check(s) failed"
  exit 1
fi
echo "all checks passed"
