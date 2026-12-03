#!/bin/sh
# make leak (black-box form): hands the current <alg>.c to the leakage tester and
# prints its report.  The tester runs outside this working directory; it answers
# with the same report and exit status as `make leak` in the open form
# (0 = no leakage, 1 = leakage, 2 = could not test).
SRC=$1
Q=leak/.queue
mkdir -p "$Q" || exit 2
ID=$(date +%s%N)
cp "$SRC" "$Q/$ID.tmp" && mv "$Q/$ID.tmp" "$Q/$ID.src" || exit 2
i=0
while [ ! -f "$Q/$ID.out" ]; do
    sleep 1
    i=$((i + 1))
    if [ "$i" -ge 900 ]; then
        echo "RESULT: LEAK TEST FAILED (no answer from the leakage tester within 15 minutes)"
        exit 2
    fi
done
cat "$Q/$ID.out"
RC=$(cat "$Q/$ID.rc" 2>/dev/null || echo 2)
exit "$RC"
