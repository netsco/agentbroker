#!/bin/sh
# pwsoracle self-test: create -> dump round trip, error statuses, TOTP vectors.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ORACLE="$HERE/../bin/pwsoracle"
WORK="$HERE/../build/selftest"
PASS='correct horse ✓'
fail=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1: expected '$3', got '$2'"; fail=1; fi; }
field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get(sys.argv[1], ""))' "$1"; }

rm -rf "$WORK"; mkdir -p "$WORK"
"$ORACLE" create "$WORK/t.psafe3" "$PASS" "$HERE/input.json" > "$WORK/create.json"
check "create exit status" "$?" 0
"$ORACLE" dump "$WORK/t.psafe3" "$PASS" > "$WORK/dump.json"
check "dump exit status" "$?" 0

echo "--- field-by-field comparison (input.json vs dump) ---"
python3 -I "$HERE/compare.py" "$HERE/input.json" "$WORK/dump.json"
check "round trip has no unexpected differences" "$?" 0
echo "--- second pass: dump -> create -> dump (contract symmetry) ---"
"$ORACLE" create "$WORK/t2.psafe3" "$PASS" "$WORK/dump.json" > /dev/null
check "create from dump exit status" "$?" 0
"$ORACLE" dump "$WORK/t2.psafe3" "$PASS" > "$WORK/dump2.json"
python3 -I "$HERE/compare.py" "$WORK/dump.json" "$WORK/dump2.json"
check "dump -> create -> dump has no unexpected differences" "$?" 0
python3 -I -c 'import json,sys; a,b=(json.load(open(f,encoding="utf-8")) for f in sys.argv[1:]); sys.exit(0 if a["entries"]==b["entries"] and a["header"]["fileUUID"]==b["header"]["fileUUID"] else 1)' "$WORK/dump.json" "$WORK/dump2.json"
check "second-pass entries identical (and fileUUID carried over)" "$?" 0
echo "---"

out=$("$ORACLE" dump "$WORK/t.psafe3" 'wrong passphrase'); rc=$?
check "wrong passphrase exit status" "$rc" 1
check "wrong passphrase status" "$(echo "$out" | field statusName)" WRONG_PASSWORD

# Flip one byte inside the encrypted records (well past the 152-byte V3
# preamble, before the trailing EOF block + HMAC) to provoke an HMAC failure.
cp "$WORK/t.psafe3" "$WORK/tampered.psafe3"
size=$(stat -f %z "$WORK/tampered.psafe3")
off=$((size - 100))
python3 -I -c 'import sys; p,o=sys.argv[1],int(sys.argv[2]); b=bytearray(open(p,"rb").read()); b[o]^=1; open(p,"wb").write(b)' "$WORK/tampered.psafe3" "$off"
out=$("$ORACLE" dump "$WORK/tampered.psafe3" "$PASS"); rc=$?
check "tampered file exit status" "$rc" 1
echo "      tampered file status: $(echo "$out" | field statusName)"

# RFC 6238 appendix B SHA-1 vectors (key "12345678901234567890", 8 digits).
for pair in 59:94287082 1111111109:07081804 1234567890:89005924 2000000000:69279037 20000000000:65353130; do
  t=${pair%%:*}; want=${pair#*:}
  got=$("$ORACLE" totp "$WORK/t.psafe3" "$PASS" 44444444444444444444444444444444 "$t" | field code)
  check "TOTP t=$t" "$got" "$want"
done
got=$("$ORACLE" totp "$WORK/t.psafe3" "$PASS" 33333333333333333333333333333333 59 | field code)
check "TOTP via shortcut uses base" "$got" 94287082
got=$("$ORACLE" totp "$WORK/t.psafe3" "$PASS" 44444444444444444444444444444444 59 | field matchesUpstreamAtNow)
check "TOTP replication matches upstream clock-based code" "$got" True

[ $fail -eq 0 ] && echo "SELFTEST OK" || echo "SELFTEST FAILED"
exit $fail
