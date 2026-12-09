#!/usr/bin/env bash
# tests/scan_big_text_test.sh -- a key glued to the end of a big text must not stall scan.sh.
#
# WHY (gramatr/claude-plugin-guards#197, hooks-macos). ctx_redact_one cut the matched span out of
# the text with ${rest/"$m"/$sent}. Under bash 3.2 that is quadratic when the match starts with a
# character that is common in the text: every occurrence starts a comparison that costs time in
# proportion to the rest of the text. 4000 log lines followed by "...sevenDB_PASSWORD=<value>" (the
# key glued to the last line, as $(...) leaves it) took over 60 s on bash 3.2.57 and ~10 s on a
# macOS runner, so the Bash output hook hit its deadline and withheld the output. With a newline
# before the key the same text took 0.2 s, which is why nothing caught it. For a big text the
# offset of the first occurrence is now found by one awk pass, checked against the text, with the
# old substitution as the fallback.
#
# Checks (scan.sh with gitleaks skipped, under the bash named by SCAN_BASH):
#   1. a secret glued to the end of ~190 KB is redacted, and the scan finishes within BIG_TEXT_CAP_SECS (20);
#   2. the same secret value twice, once early and once at the end, is redacted both times, and the
#      surrounding text is intact (the first occurrence is the one cut out first);
#   3. multibyte text before the secret in a big text (C locale): still redacted, text intact;
#   4. the same on a small input under a UTF-8 locale.
#
#   SCAN_BASH=/bin/bash bash tests/scan_big_text_test.sh
#
# All values are fabricated. Needs bash, awk, python3.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCAN="$HERE/../app/scan.sh"
SCAN_BASH="${SCAN_BASH:-bash}"
CAP="${BIG_TEXT_CAP_SECS:-20}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
pass=0 fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; }
VAL="Tq7vN2xLm9Kd4RzP8wYb"   # fabricated

line='log line number one two three four five six seven'
python3 -I -c "import sys; sys.stdout.write(sys.argv[1] + (chr(10) + sys.argv[1]) * 3999)" "$line" > "$T/big"

run() { # run INFILE [LC] -> output in $T/out, seconds in $secs
  local s e
  s=$(date +%s)
  LC_ALL="${2:-C}" SECRET_GUARD_B64=0 timeout -k 5 60 "$SCAN_BASH" "$SCAN" < "$1" > "$T/out" 2>/dev/null
  e=$(date +%s); secs=$((e - s))
}
command -v timeout >/dev/null 2>&1 || timeout() { [ "$1" = -k ] && shift 2; shift; "$@"; }   # macOS has no timeout

# 1. glued to the end of a big text
{ cat "$T/big"; printf 'DB_PASSWORD=%s' "$VAL"; } > "$T/in1"
[ "$(wc -c < "$T/in1")" -gt 190000 ] && ok || bad "fixture is not about 190 KB"
run "$T/in1"
grep -qF "$VAL" "$T/out" && bad "1: the secret is still in the output" || ok
grep -q 'REDACTED' "$T/out" && ok || bad "1: no redaction in the output"
[ "$secs" -le "$CAP" ] && ok || bad "1: glued key at the end of 190 KB took ${secs} s (cap ${CAP} s)"
echo "timing: glued 190 KB scan ${secs} s under $("$SCAN_BASH" -c 'echo $BASH_VERSION')"

# 2. same value early and at the end
{ printf 'first DB_PASSWORD=%s\n' "$VAL"; cat "$T/big"; printf 'DB_PASSWORD=%s' "$VAL"; } > "$T/in2"
run "$T/in2"
grep -qF "$VAL" "$T/out" && bad "2: a copy of the secret is still in the output" || ok
[ "$(grep -c 'DB_PASSWORD=\*\*\*REDACTED' "$T/out")" -eq 2 ] && ok || bad "2: expected both occurrences redacted"
[ "$(grep -c "^$line\$" "$T/out")" -eq 3999 ] && ok || bad "2: the surrounding text changed"

# 3. multibyte text before the secret in a big text, C locale (what the plugin hook runs scan.sh in): the bytes pass
# through, the secret is redacted, the multibyte text is intact
{ printf '日本語のログ ünïcödé\n'; cat "$T/big"; printf 'DB_PASSWORD=%s' "$VAL"; } > "$T/in3"
run "$T/in3" C
grep -qF "$VAL" "$T/out" && bad "3: the secret is still in the output" || ok
grep -q '^日本語のログ ünïcödé$' "$T/out" && ok || bad "3: multibyte text changed"

# 4. small input, UTF-8 locale: still redacted, multibyte text intact (a big text in a UTF-8 locale is not run under
# bash 3.2: it handles every substring operation one character at a time there)
{ printf '日本語のログ ünïcödé\n'; printf 'DB_PASSWORD=%s\n' "$VAL"; } > "$T/in4"
run "$T/in4" C.UTF-8
grep -qF "$VAL" "$T/out" && bad "4: the secret is still in the output" || ok
grep -q '^日本語のログ ünïcödé$' "$T/out" && ok || bad "4: multibyte text changed"

echo "scan_big_text: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
