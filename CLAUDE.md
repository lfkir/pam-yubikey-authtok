# pam_yubikey_authtok

PAM auth module: after passwordless YubiKey login (`pam_u2f.so`), decrypt the
user's stored keyring password with YubiKey HMAC-SHA1 challenge-response and set
`PAM_AUTHTOK`, so `pam_gnome_keyring.so` can unlock the login keyring.

## Layout
- `pam_yubikey_authtok.c` — the module (single file, C, links `-lpam -lcrypto`).
- `setup-secret.sh` — creates `~/.config/yubikey-keyring/secret.enc` (run as the user).
- `test/` — `harness.c` (pam_start_confdir driver), `run.sh` (test cases), fake `ykchalresp`.
- `Makefile` — `make`, `make test`, `sudo make install`.

## Blob format (`secret.enc`, mode 0600, owned by user)
```
<64 hex chars: random 32-byte challenge>\n
<output of: openssl enc -aes-256-cbc -pbkdf2 -iter 10000 -salt -pass fd:3>
```
Plaintext is `YKA1\n` + password (magic detects a wrong key). The passphrase is the 40-hex-char `ykchalresp -2 -x <challenge>` output.
Module and `setup-secret.sh` must agree on cipher, digest (sha256), iter (10000).

## Rules
- The module must never block login: every failure path returns `PAM_IGNORE`.
- Zero every secret buffer with `explicit_bzero` before return.
- File access as the target user (euid/egid/groups dropped); `ykchalresp` runs fully
  dropped (`initgroups`/`setgid`/`setuid`) in the child, clean env, no inherited fds.
- Test seams are compile-time macros only (`TEST_SECRET_PATH`, `YKCHALRESP_PATH`,
  `YK_TIMEOUT_MS`); production build uses defaults.

## Phases
1. Scaffold: repo, CLAUDE.md, README. ✅
2. Module + Makefile. ✅
3. `setup-secret.sh` + PAM config in README + udev rule. ✅
4. Tests (`make test`, no root, no YubiKey needed). ✅ Hardware check is manual (README).

## Test plan (`make test`)
Builds a test `.so` with a fake `ykchalresp` and a temp secret path, then drives
`pam_authenticate` through `pam_start_confdir` with a stack of
`pam_yubikey_authtok.so` + `pam_exec.so expose_authtok` (which dumps the AUTHTOK it sees).
Cases: no file → IGNORE/prompt fallback; valid blob → password; trailing newline
stripped; wrong response → fallback; bad permissions (0644) → fallback;
ykchalresp failure → fallback; key busy (fails twice) → retried, success;
ykchalresp hang → killed after timeout, fallback (no retry).
