#!/usr/bin/env bash
# Tests scripts/rerun-lost-jobs.sh against recorded GitHub API answers, cut down to the fields it
# reads. A stand-in for `gh` serves them and records a rerun, so nothing reaches GitHub.
#
#   scripts/test-rerun-lost-jobs.sh
set -euo pipefail

script=$(cd "$(dirname "$0")" && pwd)/rerun-lost-jobs.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ANSWERS=$tmp/answers
mkdir "$tmp/bin" "$tmp/recorded"

cat >"$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
case "$*" in
  "api repos/o/r/actions/runs/7") cat "$ANSWERS/run.json" ;;
  "api repos/o/r/actions/runs/7/attempts/"*"/jobs?per_page=100") cat "$ANSWERS/jobs.json" ;;
  "api repos/o/r/check-runs/12/annotations") cat "$ANSWERS/annotations.json" ;;
  "api repos/o/r/pulls?state=open&per_page=100") cat "$ANSWERS/pulls.json" ;;
  "api repos/o/r/actions/workflows/5/runs?event="*"&per_page=100") cat "$ANSWERS/runs.json" ;;
  "run rerun 7 --failed --repo o/r") touch "$ANSWERS/reran" ;;
  *) echo "unexpected call: gh $*" >&2; exit 1 ;;
esac
GH
chmod +x "$tmp/bin/gh"

# A pull request run whose macOS job got no runner.
cat >"$tmp/recorded/run.json" <<'JSON'
{"id": 7, "run_number": 200, "run_attempt": 1, "workflow_id": 5, "event": "pull_request",
 "conclusion": "failure", "head_sha": "aaa", "head_branch": "topic",
 "head_repository": {"id": 1}, "repository": {"id": 1}, "actor": {"login": "someone"}}
JSON
cat >"$tmp/recorded/jobs.json" <<'JSON'
{"jobs": [
  {"id": 11, "name": "verify linux", "conclusion": "success", "steps": [{}, {}]},
  {"id": 12, "name": "verify macos", "conclusion": "cancelled", "steps": []},
  {"id": 13, "name": "host", "conclusion": "skipped", "steps": []}]}
JSON
cat >"$tmp/recorded/annotations.json" <<'JSON'
[{"annotation_level": "failure",
  "message": "The job was not acquired by Runner of type hosted even after multiple attempts"},
 {"annotation_level": "notice",
  "message": "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times."}]
JSON
echo '[{"head": {"sha": "aaa"}}, {"head": {"sha": "bbb"}}]' >"$tmp/recorded/pulls.json"
cat >"$tmp/recorded/runs.json" <<'JSON'
{"workflow_runs": [
  {"run_number": 201, "head_branch": "other", "head_repository": {"id": 1}},
  {"run_number": 201, "head_branch": "topic", "head_repository": {"id": 2}},
  {"run_number": 200, "head_branch": "topic", "head_repository": {"id": 1}},
  {"run_number": 199, "head_branch": "topic", "head_repository": {"id": 1}}]}
JSON

failures=0
# check <case> <rerun: yes or no> <text of the decision> [<file> <jq edit of that answer>]...
# FLAG adds an option to the call, and STATUS is the exit status to expect (default 0).
check() {
  local name=$1 want_rerun=$2 want_text=$3 output status=0 reran=no
  shift 3
  rm -rf "$ANSWERS"
  cp -R "$tmp/recorded" "$ANSWERS"
  while [ $# -gt 0 ]; do
    jq "$2" "$tmp/recorded/$1.json" >"$ANSWERS/$1.json"
    shift 2
  done
  # shellcheck disable=SC2086 # no word when FLAG is empty
  output=$(PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r GITHUB_STEP_SUMMARY="$ANSWERS/summary" \
    "$script" ${FLAG:-} 7 2>&1) || status=$?
  [ ! -e "$ANSWERS/reran" ] || reran=yes
  if [ "$reran" = "$want_rerun" ] && [[ $output == *"$want_text"* ]] &&
    [ "$status" -eq "${STATUS:-0}" ] && [ "$output" = "$(cat "$ANSWERS/summary")" ]; then
    echo "ok: $name"
  else
    echo "FAIL: $name: rerun $reran (want $want_rerun), exit status $status, output: $output" >&2
    failures=$((failures + 1))
  fi
}

real_failure='.jobs[0].conclusion = "failure"'
replaced='[{"annotation_level": "failure", "message":
  "Canceling since a higher priority waiting request for ci-refs/pull/86/merge exists"}, .[1]]'

check "lost job" yes "started the failed jobs again. No runner for: verify macos."
FLAG=--dry-run check "lost job, dry run" no "would run the failed jobs again"
check "lost job of a Dependabot run" yes "started" run '.actor.login = "dependabot[bot]"'
check "lost job on main" yes "started" \
  run '.event = "push" | .head_branch = "main"' pulls '[]'
check "attempt 9" yes "started" run '.run_attempt = 9'
STATUS=1 check "attempt 10" no "limit of 10 attempts" run '.run_attempt = 10'
check "success" no "conclusion is success" run '.conclusion = "success"'
check "cancelled run" no "conclusion is cancelled" run '.conclusion = "cancelled"' \
  annotations "$replaced"
check "job cancelled by a newer push" no '"verify macos" ended as cancelled' \
  annotations "$replaced"
check "capacity notice alone" no '"verify macos" ended as cancelled' annotations '.[1:]'
check "real failure" no '"verify linux" ended as failure' \
  jobs "$real_failure | .jobs[1].conclusion = \"success\""
check "lost job and a real failure" no '"verify linux" ended as failure' jobs "$real_failure"
check "real failure after a lost job" no '"verify linux" ended as failure' \
  jobs "$real_failure | .jobs |= reverse"
check "job cancelled in a step" no '"verify macos" ended as cancelled' jobs '.jobs[1].steps = [{}]'
check "no failed job" no "no job of it failed" jobs '.jobs = []'
check "fork" no "from a fork" run '.head_repository.id = 2'
check "deleted fork" no "from a fork" run '.head_repository = null'
check "older head of the pull request" no "not of the current head" pulls '.[1:]'
check "closed pull request" no "not of the current head" pulls '[]'
check "newer run of the same head" no "a newer run replaced it" \
  runs '.workflow_runs[0].head_branch = "topic"'
check "newer run on main" no "a newer run replaced it" \
  run '.event = "push" | .head_branch = "main"' runs '.workflow_runs[0].head_branch = "main"'

status=0
output=$(PATH="$tmp/bin:$PATH" "$script" 7/../8 2>&1) || status=$?
if [ "$status" -eq 2 ] && [ "$output" = "the run id must have digits only" ]; then
  echo "ok: run id with other characters"
else
  echo "FAIL: run id with other characters: exit status $status, output: $output" >&2
  failures=$((failures + 1))
fi

[ "$failures" -eq 0 ] || { echo "FAIL: $failures cases" >&2; exit 1; }
