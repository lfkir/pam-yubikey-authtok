#!/bin/bash
# Usage: test/run.sh <build dir>   (invoked by `make test`)
set -uo pipefail
B=$1
HERE=$(cd "$(dirname "$0")" && pwd)
SECRET=$B/secret.enc
GOT=$B/authtok
mkdir -p "$B/pam.d"
cat > "$B/dump.sh" <<EOF
#!/bin/sh
tr -d '\\000' > "$GOT"
EOF
chmod +x "$B/dump.sh"
cat > "$B/pam.d/t" <<EOF
auth optional $B/pam_yubikey_authtok.so
auth required pam_exec.so quiet expose_authtok $B/dump.sh
EOF

fails=0
make_secret() { # <password bytes>
    printf '%s' "$1" | KEYRING="$B/login.keyring" YKCHALRESP="$HERE/fake-ykchalresp" \
        "$HERE/../setup-secret.sh" "$SECRET" 2>"$B/setup.log"
}
check() { # <name> <expected authtok>
    rm -f "$GOT"
    "$B/harness" "$B/pam.d" t "$(id -un)" >/dev/null
    local got; got=$(cat "$GOT" 2>/dev/null)
    if [ "$got" = "$2" ]; then echo "ok   $1"; else echo "FAIL $1: got '$got' want '$2'"; fails=$((fails+1)); fi
}
rm -rf "$SECRET" "$B/fail" "$B/hang" "$B/busy" "$B/keyring-backup"
echo "fake keyring" > "$B/login.keyring"

check "no secret file -> fallback prompt" PROMPTED

make_secret 'hunter2 pass'
check "valid secret -> AUTHTOK set" 'hunter2 pass'
if cmp -s "$B/login.keyring" "$B"/keyring-backup/login.keyring.* && grep -q 'Backup has been made' "$B/setup.log"
then echo "ok   setup backs up keyring and says so"
else echo "FAIL setup keyring backup"; fails=$((fails+1)); fi

# setup-secret.sh can't store a newline, so build this blob by hand in the same format.
chal=$(openssl rand -hex 32)
{ printf '%s\n' "$chal"
  printf 'YKA1\nwith newline\n\r\n' | openssl enc -aes-256-cbc -pbkdf2 -iter 10000 -salt \
    -pass fd:3 3<<<"$("$HERE/fake-ykchalresp" -2 -x "$chal")"
} > "$SECRET"
check "trailing newlines stripped" 'with newline'

chmod 0644 "$SECRET"
check "group/world-readable file rejected" PROMPTED
chmod 0600 "$SECRET"

touch "$B/fail"
check "ykchalresp failure -> fallback" PROMPTED
rm -f "$B/fail"

echo 2 > "$B/busy"
check "key busy twice -> retried, AUTHTOK set" 'with newline'
rm -f "$B/busy"

touch "$B/hang"
start=$SECONDS
check "ykchalresp hang -> killed, fallback" PROMPTED
rm -f "$B/hang"
[ $((SECONDS - start)) -lt 5 ] || { echo "FAIL hang not killed in time"; fails=$((fails+1)); }

# Re-encrypt with a different "YubiKey" (wrong response): swap the challenge line.
{ printf '%064d\n' 0; tail -c +66 "$SECRET"; } > "$SECRET.x" && mv "$SECRET.x" "$SECRET" && chmod 600 "$SECRET"
check "wrong YubiKey response -> fallback" PROMPTED

printf 'garbage\n' > "$SECRET"
check "malformed file -> fallback" PROMPTED

rm -f "$SECRET"
[ $fails -eq 0 ] && echo "all tests passed" || { echo "$fails test(s) failed"; exit 1; }
