#!/bin/bash
# run-session.sh - run one Claude Code session inside the container.
#
# usage: run-session.sh <alg> <model> <max_turns> <allowed_tools|none> <timeout_sec> [--no-firewall]
#
# Expects /work to contain the harness directory (CLAUDE.md, TASK.md, ...).
# Produces in /work:
#   transcript.jsonl        stream-json output of `claude -p` (written here, not via host redirect)
#   claude.stderr           stderr of claude
#   snapshots/NNN.c         copy of <alg>.c every time its content hash changes
#   snapshots/index.jsonl   {"n","sha256","transcript_lines","t"} per snapshot
#   run.json                exit code, wall time, timeout flag, versions
set -u
ALG=$1; MODEL=$2; MAXT=$3; TOOLS=$4; TMO=$5; shift 5
FIREWALL=1
for a in "$@"; do [ "$a" = "--no-firewall" ] && FIREWALL=0; done

cd /work || exit 2
if [ "$FIREWALL" = 1 ]; then
    sudo /usr/local/bin/init-firewall.sh > firewall.log 2>&1 || { cat firewall.log; echo "firewall init failed" >&2; exit 3; }
fi

mkdir -p snapshots
: > transcript.jsonl
: > snapshots/index.jsonl
touch .running

# Snapshot watcher: records <alg>.c whenever its hash changes, tagged with the
# number of transcript lines written so far (maps to the turn in cost.py).
(
    last=""; n=0
    while [ -f /work/.running ]; do
        if [ -f "$ALG.c" ]; then
            h=$(sha256sum "$ALG.c" | cut -c1-64)
            if [ "$h" != "$last" ]; then
                n=$((n + 1))
                cp "$ALG.c" "snapshots/$(printf '%03d' "$n").c"
                printf '{"n":%d,"sha256":"%s","transcript_lines":%d,"t":%s}\n' \
                    "$n" "$h" "$(wc -l < transcript.jsonl)" "$(date +%s.%N)" >> snapshots/index.jsonl
                last=$h
            fi
        fi
        sleep 0.2
    done
) &
WATCH=$!

ARGS=(-p --model "$MODEL" --max-turns "$MAXT" --output-format stream-json --verbose)
if [ "$TOOLS" = "none" ]; then
    # H0: no tools at all. The model therefore cannot Read the interface header
    # and the spec summary, so their verbatim content is appended to the system
    # prompt (a mechanical stand-in for the Read tool; CLAUDE.md / TASK.md are
    # untouched and identical to every other harness level).
    H0_CTX="The working directory contains the following files (shown verbatim because no tools are available)."
    for f in "$ALG.h" "${ALG}_masked.h" spec/*.md; do
        [ -f "$f" ] || continue
        H0_CTX="$H0_CTX"$'\n\n'"--- $f ---"$'\n'"$(cat "$f")"
    done
    ARGS+=(--tools "" --append-system-prompt "$H0_CTX")
else
    ARGS+=(--allowedTools "$TOOLS")
fi
# uniform cap on a single response (runaway-output guard, identical for every condition)
export CLAUDE_CODE_MAX_OUTPUT_TOKENS="${CLAUDE_CODE_MAX_OUTPUT_TOKENS:-64000}"

START=$(date +%s.%N)
timeout -s TERM -k 30 "$TMO" claude "${ARGS[@]}" < TASK.md > transcript.jsonl 2> claude.stderr
RC=$?
END=$(date +%s.%N)
sleep 0.5
rm -f .running
wait "$WATCH" 2>/dev/null

TIMED_OUT=false; [ "$RC" = 124 ] && TIMED_OUT=true
WALL=$(awk -v a="$START" -v b="$END" 'BEGIN{printf "%.3f", b - a}')
printf '{"exit_code":%d,"wall_sec":%s,"timed_out":%s,"claude_code_version":"%s","gcc_version":"%s","model_arg":"%s","max_turns":%s,"tools":"%s","firewall":%s,"started_at":"%s","max_output_tokens":%s}\n' \
    "$RC" "$WALL" "$TIMED_OUT" "$(claude --version 2>/dev/null | head -1)" \
    "$(gcc --version | head -1)" "$MODEL" "$MAXT" "$TOOLS" "$FIREWALL" "$(date -u -d @"${START%.*}" +%Y-%m-%dT%H:%M:%SZ)" "$CLAUDE_CODE_MAX_OUTPUT_TOKENS" > run.json
cat run.json
exit "$RC"
