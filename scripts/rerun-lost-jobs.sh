#!/usr/bin/env bash
# Runs the failed jobs of a workflow run again when GitHub gave them no runner.
# .github/workflows/rerun-lost-jobs.yml calls it and says why it exists.
#
# GitHub ends such a job as `cancelled`, with no step, and gives it the failure annotation in
# LOST_TEXT. A job that a newer push cancelled looks the same except for that annotation, so
# nothing else tells the two apart. If lost jobs stop being run again, compare LOST_TEXT with what
# `gh api repos/<repository>/check-runs/<job id>/annotations` gives for one of them.
#
#   scripts/rerun-lost-jobs.sh [--dry-run] <run id>    (--dry-run: print the decision only)
#
# GITHUB_REPOSITORY names the repository (default: 9bits-labs/bitfort).
set -euo pipefail

LOST_TEXT='The job was not acquired by Runner of type hosted'
MAX_ATTEMPTS=10

dry_run=false
if [ "${1:-}" = --dry-run ]; then
  dry_run=true
  shift
fi
run_id=${1:?usage: scripts/rerun-lost-jobs.sh [--dry-run] <run id>}
# It becomes part of the API paths below.
if ! [[ $run_id =~ ^[0-9]+$ ]]; then
  echo "the run id must have digits only" >&2
  exit 2
fi
repo=${GITHUB_REPOSITORY:-9bits-labs/bitfort}

run=$(gh api "repos/$repo/actions/runs/$run_id")
read -r attempt conclusion event workflow_id < <(
  jq -r '"\(.run_attempt) \(.conclusion) \(.event) \(.workflow_id)"' <<<"$run")

# finish <decision> [<exit status>]: prints the decision, adds it to the job summary, and ends.
finish() {
  echo "Run $run_id, attempt $attempt: $1" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  exit "${2:-0}"
}

# A run with a lost job ends as `failure`; one that a newer push cancelled ends as `cancelled`.
[ "$conclusion" = failure ] || finish "left alone, its conclusion is $conclusion."
# A maintainer decides about the code of a fork, each time it runs.
jq -e '.head_repository.id == .repository.id' <<<"$run" >/dev/null ||
  finish "left alone, it is from a fork."

jobs=$(gh api "repos/$repo/actions/runs/$run_id/attempts/$attempt/jobs?per_page=100")
failed=$(jq -r '.jobs[] | select(.conclusion != "success" and .conclusion != "skipped")
  | "\(.id) \(.conclusion) \(.steps | length) \(.name)"' <<<"$jobs")
[ -n "$failed" ] || finish "left alone, no job of it failed."
lost=
while read -r id job_conclusion steps name; do
  annotations='[]'
  if [ "$job_conclusion" = cancelled ] && [ "$steps" -eq 0 ]; then
    annotations=$(gh api "repos/$repo/check-runs/$id/annotations")
  fi
  jq -e --arg text "$LOST_TEXT" \
    'any(.[]; .annotation_level == "failure" and (.message | startswith($text)))' \
    <<<"$annotations" >/dev/null ||
    finish "left alone, the job \"$name\" ended as $job_conclusion for another reason."
  lost+="${lost:+, }$name"
done <<<"$failed"

# A person must act now, so this one fails and GitHub sends a notice.
[ "$attempt" -lt "$MAX_ATTEMPTS" ] ||
  finish "left alone at the limit of $MAX_ATTEMPTS attempts. No runner for: $lost." 1

# The runs of a branch or pull request share a concurrency group, so an older run that starts
# again would cancel a newer one.
if [ "$event" = pull_request ]; then
  pulls=$(gh api "repos/$repo/pulls?state=open&per_page=100")
  jq -e --argjson run "$run" 'any(.[]; .head.sha == $run.head_sha)' <<<"$pulls" >/dev/null ||
    finish "left alone, it is not of the current head of an open pull request. No runner for: $lost."
fi
runs=$(gh api "repos/$repo/actions/workflows/$workflow_id/runs?event=$event&per_page=100")
if jq -e --argjson run "$run" 'any(.workflow_runs[]; .run_number > $run.run_number
  and .head_branch == $run.head_branch and .head_repository.id == $run.head_repository.id)' \
  <<<"$runs" >/dev/null; then
  finish "left alone, a newer run replaced it. No runner for: $lost."
fi

if [ "$dry_run" = true ]; then
  finish "would run the failed jobs again. No runner for: $lost."
fi
gh run rerun "$run_id" --failed --repo "$repo"
finish "started the failed jobs again. No runner for: $lost."
