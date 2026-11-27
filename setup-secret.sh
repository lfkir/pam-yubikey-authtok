#!/bin/bash
# Encrypt your GNOME login-keyring password with the YubiKey (slot 2 HMAC-SHA1 challenge-response).
# Run as the target user (not root). Re-run after changing your keyring/login password.
set -euo pipefail
umask 077
YKCHALRESP=${YKCHALRESP:-ykchalresp}
OUT=${1:-$HOME/.config/yubikey-keyring/secret.enc}
KEYRING=${KEYRING:-${XDG_DATA_HOME:-$HOME/.local/share}/keyrings/login.keyring}
BACKUP_DIR=$(dirname "$OUT")/keyring-backup

# A wrong secret.enc + a manual unlock makes gnome-keyring re-encrypt the keyring with the
# wrong password. A copy taken now still opens with the current keyring password.
if [ -f "$KEYRING" ]; then
    mkdir -p "$BACKUP_DIR"
    bak=$BACKUP_DIR/login.keyring.$(date +%Y%m%d-%H%M%S)
    cp --preserve=timestamps "$KEYRING" "$bak"
    echo "Backup has been made: $bak (opens with your CURRENT keyring password)" >&2
else
    echo "No login keyring at $KEYRING, nothing to back up" >&2
fi

IFS= read -rsp 'Keyring (login) password: ' pw || true; echo >&2
if [ -t 0 ]; then
    IFS= read -rsp 'Repeat: ' pw2; echo >&2
    [ "$pw" = "$pw2" ] || { echo 'Passwords differ' >&2; exit 1; }
    unset pw2
fi
[ -n "$pw" ] || { echo 'Empty password' >&2; exit 1; }

chal=$(openssl rand -hex 32)
resp=$("$YKCHALRESP" -2 -x "$chal")   # needs the key plugged in
[ "${#resp}" -eq 40 ] || { echo 'ykchalresp failed (is slot 2 configured?)' >&2; exit 1; }

mkdir -p "$(dirname "$OUT")"
# printf is a bash builtin, so the password never appears in argv/proc; passphrase goes via fd 3.
{ printf '%s\n' "$chal"
  printf 'YKA1\n%s' "$pw" | openssl enc -aes-256-cbc -pbkdf2 -iter 10000 -salt -pass fd:3 3<<<"$resp"
} > "$OUT.tmp"
unset pw resp
chmod 0600 "$OUT.tmp"
mv -f "$OUT.tmp" "$OUT"
echo "Wrote $OUT" >&2
