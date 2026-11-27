# pam_yubikey_authtok

When you log in to GDM with only a YubiKey touch (`pam_u2f.so`), there is no password,
so `pam_gnome_keyring.so` can't unlock your login keyring. This module decrypts your
keyring password with the YubiKey and sets `PAM_AUTHTOK` just before
`pam_gnome_keyring.so` runs. If anything fails it returns `PAM_IGNORE`, so login still works.

## Touches: why challenge-response
| Method | Touches at GDM |
|---|---|
| `pam_u2f` + HMAC-SHA1 challenge-response, slot without touch (**used here**) | **1** |
| `pam_u2f` + FIDO2 `hmac-secret` with `up=true` | 2 |
| `pam_u2f` + FIDO2 `hmac-secret` with `up=false` | 1, but you have to store a credential ID, and a PIN-protected credential adds a PIN prompt GDM can't show |

Challenge-response is one `ykchalresp` call, needs no PIN, and uses OTP slot 2, which
doesn't affect your FIDO2/U2F credentials.

## Install
```sh
make && make test                 # tests need no root and no YubiKey
sudo make install                 # -> /usr/local/lib/security/pam_yubikey_authtok.so
```
Dependencies: `pam`, `openssl` (libcrypto), `yubikey-personalization` (`ykchalresp`), `acl` (`setfacl`).

## One-time setup
```sh
ykman otp chalresp --generate 2   # program slot 2 (no --touch => no second touch). Overwrites slot 2!
./setup-secret.sh                 # as yourself: enter your login-keyring password
                                  # -> ~/.config/yubikey-keyring/secret.enc (0600)
```
Run `setup-secret.sh` again whenever your keyring password changes. Each run first
copies your login keyring to `~/.config/yubikey-keyring/keyring-backup/` and prints
`Backup has been made: <path>`. That copy opens with the keyring password you had then.

> **⚠ WARNING: IF A YUBIKEY LOGIN LEAVES YOUR KEYRING LOCKED ("LOGIN KEYRING DID NOT GET
> UNLOCKED"), DO NOT UNLOCK IT BY HAND. GNOME-KEYRING WILL SILENTLY RE-ENCRYPT THE KEYRING
> WITH THE WRONG PASSWORD FROM `secret.enc` ("FIXED LOGIN KEYRING PASSWORD TO MATCH LOGIN
> PASSWORD" IN THE JOURNAL). IF YOU THEN RE-RUN `setup-secret.sh`, THAT PASSWORD IS GONE
> AND THE KEYRING CANNOT BE RECOVERED. FIRST FIX `secret.enc` (RUN `setup-secret.sh` WITH
> YOUR CURRENT KEYRING PASSWORD), THEN LOG IN AGAIN. KEEP THE BACKUPS IN
> `~/.config/yubikey-keyring/keyring-backup/`.**

At the greeter, your user doesn't own the seat yet, so it can't open the YubiKey.
Give it access through a group:
```sh
sudo groupadd -r yubikey && sudo usermod -aG yubikey "$USER"
sudo install -m0644 contrib/75-yubikey-chalresp.rules /etc/udev/rules.d/
sudo udevadm control --reload && sudo udevadm trigger -s usb
getfacl /dev/bus/usb/*/* 2>/dev/null | grep -B3 'group:yubikey'   # should list the key
```

## PAM configuration
`pam_u2f.so sufficient` must **not** come first. `sufficient` ends the stack, so
`pam_gnome_keyring.so` never runs. Use this order instead: u2f → this module → keyring → done.
If u2f fails, `default=3` skips the next three lines and you get the normal password path.

**Arch: `/etc/pam.d/gdm-password`, auth section**
```
auth   [success=ok default=3]  pam_u2f.so nounmap cue authfile=/etc/yubico/u2f_keys
auth   optional                /usr/local/lib/security/pam_yubikey_authtok.so
auth   optional                pam_gnome_keyring.so
auth   sufficient              pam_permit.so
auth   include                 system-local-login
-auth  optional                pam_gnome_keyring.so
-auth  optional                pam_oo7.so
```
Leave the `account`/`password`/`session` lines as they are. `session optional
pam_gnome_keyring.so auto_start` is the line that actually unlocks the keyring.

**Debian/Ubuntu: `/etc/pam.d/gdm-password`**: put the same four lines after the
`pam_succeed_if.so user != root` line and before `@include common-auth`.

**`/etc/pam.d/system-auth` / `common-auth`**: don't add this module there, and don't
put `pam_u2f.so sufficient` there for GDM's sake. Through `include` it would end the
gdm stack before the keyring line. If you want u2f for sudo or a TTY, add it to those
services' own files.

Note: on the u2f path the `system-local-login` auth modules (faillock, nologin) are
skipped. Your current `sufficient`-first config already skips them.

## Test safely before touching GDM
1. Keep a root shell open on another TTY (`Ctrl+Alt+F3`, `sudo -i`) while you edit `/etc/pam.d`.
2. Make a throwaway service and run it with `pamtester` (AUR):
   ```sh
   sudo tee /etc/pam.d/yk-test <<'EOF'
   auth [success=ok default=die] pam_u2f.so cue authfile=/etc/yubico/u2f_keys
   auth required /usr/local/lib/security/pam_yubikey_authtok.so
   EOF
   sudo pamtester yk-test "$USER" authenticate   # touch once
   journalctl -t pamtester -n5                    # expect "PAM_AUTHTOK set for <user>"
   sudo rm /etc/pam.d/yk-test
   ```
3. Only then edit `gdm-password`. Log out and test. If it breaks, fix it from the root TTY.

## Security notes
- `secret.enc` has to be a regular file owned by you with mode `0600`. Otherwise the
  module ignores it. Opening it as root is not allowed (`O_NOFOLLOW`; the module reads it
  with your euid, egid and groups).
- Format: a random challenge, then AES-256-CBC (PBKDF2-SHA256, key = slot-2 HMAC response).
  A magic prefix detects a wrong key. The file can't be decrypted without your YubiKey.
- A slot without touch means that any process with USB access to the key
  (you, plus members of `yubikey`) can work out the response while the key is plugged in.
  Together with `secret.enc`, that gives your keyring password. Keep `yubikey` to
  yourself. For more safety, program the slot with `--touch`: that costs a second touch,
  and you need `make CPPFLAGS=-DYK_TIMEOUT_MS=15000` (default timeout 5 s).
- Core dumps: the module sets `PR_SET_DUMPABLE=0` while it holds secrets and wipes all
  buffers with `explicit_bzero`. To disable dumps system-wide as well, set
  `Storage=none` in `/etc/systemd/coredump.conf`.
- `ykchalresp` runs fully dropped to your user, with an empty environment, no inherited
  fds, and a 5 s timeout.
- Logs: `journalctl -b | grep pam_yubikey_authtok`.
