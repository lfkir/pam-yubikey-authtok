/*
 * pam_yubikey_authtok — set PAM_AUTHTOK from a YubiKey-decrypted secret so that
 * pam_gnome_keyring.so can unlock the login keyring after passwordless pam_u2f login.
 *
 * Secret: ~/.config/yubikey-keyring/secret.enc (see setup-secret.sh / CLAUDE.md).
 * Every failure returns PAM_IGNORE: this module can never block a login.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <openssl/evp.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

/* ---- Configuration -------------------------------------------------------
 * YKCHALRESP_PATH, YK_SLOT and YK_TIMEOUT_MS may be overridden at compile time
 * (the test build points them at a fake ykchalresp and a short timeout). */

/* Absolute path of the ykchalresp binary; executed directly, never via PATH. */
#ifndef YKCHALRESP_PATH
#define YKCHALRESP_PATH "/usr/bin/ykchalresp"
#endif
/* ykchalresp slot option: HMAC-SHA1 challenge-response is configured in slot 2. */
#ifndef YK_SLOT
#define YK_SLOT "-2"
#endif
/* Max wall time for one ykchalresp run before it is killed (e.g. waiting on a touch). */
#ifndef YK_TIMEOUT_MS
#define YK_TIMEOUT_MS 5000
#endif
#define YK_RETRIES 5        /* key can be busy right after pam_u2f's FIDO touch */
#define YK_RETRY_DELAY_MS 300 /* pause between retries of a failed ykchalresp */
#define SECRET_REL ".config/yubikey-keyring/secret.enc" /* relative to the user's home */
#define PBKDF2_ITER 10000 /* must match setup-secret.sh */
#define CHAL_HEX_LEN 64   /* challenge line: 32 random bytes as hex */
#define RESP_HEX_LEN 40   /* HMAC-SHA1 response: 20 bytes as hex */
#define MAX_BLOB 4096     /* upper bound on secret.enc size */
#define MAGIC "YKA1\n" /* plaintext prefix: detects a wrong key (CBC padding alone passes ~1/256) */
#define MAGIC_LEN 5

/* Saved credentials of the calling process, so they can be restored after
 * temporarily switching to the target user with drop_privs(). */
struct privs {
    uid_t euid;       /* original effective uid */
    gid_t egid;       /* original effective gid */
    int ngroups;      /* number of saved supplementary groups; -1 = not changed */
    gid_t groups[64]; /* original supplementary groups (only saved when root) */
};

/* Temporarily switch effective credentials to the target user so file access is
 * checked as that user (not root). Saves the current ones in *p for restore_privs().
 * Supplementary groups are only changed when running as root.
 * Returns 0 on success, -1 on failure (logged). Call restore_privs() either way. */
static int drop_privs(pam_handle_t *pamh, const struct passwd *pw, struct privs *p)
{
    p->euid = geteuid();
    p->egid = getegid();
    p->ngroups = -1;
    if (p->euid == 0) {
        p->ngroups = getgroups(64, p->groups);
        if (p->ngroups < 0 || setgroups(1, &pw->pw_gid) != 0) {
            pam_syslog(pamh, LOG_ERR, "setgroups: %m");
            return -1;
        }
    }
    if (setegid(pw->pw_gid) != 0 || seteuid(pw->pw_uid) != 0) {
        pam_syslog(pamh, LOG_ERR, "drop privileges: %m");
        return -1;
    }
    return 0;
}

/* Restore the credentials saved by drop_privs(). euid goes first: regaining root
 * is what allows the egid and group changes that follow.
 * Returns 0 on success, -1 on failure (logged at LOG_CRIT; caller must bail out). */
static int restore_privs(pam_handle_t *pamh, const struct privs *p)
{
    if (seteuid(p->euid) != 0 || setegid(p->egid) != 0 ||
        (p->ngroups >= 0 && setgroups(p->ngroups, p->groups) != 0)) {
        pam_syslog(pamh, LOG_CRIT, "restore privileges: %m");
        return -1;
    }
    return 0;
}

/* Read the whole secret file at `path` into buf (at most cap bytes).
 * Meant to be called with privileges dropped to the user. Refuses symlinks,
 * non-regular files, files not owned by the user, any group/other permission
 * bits, and empty or oversized files.
 * Returns the number of bytes read, 0 if the file does not exist (normal
 * password login), or -1 on any other error (logged). */
static ssize_t read_blob(pam_handle_t *pamh, const struct passwd *pw, const char *path,
                         unsigned char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT || errno == ENOTDIR)
            return 0;
        pam_syslog(pamh, LOG_ERR, "open %s: %m", path);
        return -1;
    }
    struct stat st;
    ssize_t n = -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        pam_syslog(pamh, LOG_ERR, "%s: not a regular file", path);
    } else if (st.st_uid != pw->pw_uid || (st.st_mode & 077)) {
        pam_syslog(pamh, LOG_ERR, "%s: must be owned by %s with mode 0600", path, pw->pw_name);
    } else if (st.st_size <= 0 || (size_t)st.st_size > cap) {
        pam_syslog(pamh, LOG_ERR, "%s: bad size", path);
    } else {
        size_t got = 0;
        while (got < (size_t)st.st_size) {
            ssize_t r = read(fd, buf + got, cap - got);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                break;
            got += (size_t)r;
        }
        if (got == (size_t)st.st_size)
            n = (ssize_t)got;
        else
            pam_syslog(pamh, LOG_ERR, "%s: short read", path);
    }
    close(fd);
    return n;
}

/* Milliseconds elapsed since *t0 (a CLOCK_MONOTONIC timestamp). */
static long ms_since(const struct timespec *t0)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - t0->tv_sec) * 1000 + (t.tv_nsec - t0->tv_nsec) / 1000000;
}

/* Send the hex challenge `chal` to the YubiKey via `ykchalresp YK_SLOT -x <chal>`.
 *
 * Child: stdin is /dev/null, stdout and stderr go to one pipe, all other fds are
 * closed, credentials are fully dropped to the user (groups, gid, uid; then it
 * checks root cannot be regained), and ykchalresp is exec'd with a minimal env.
 * Parent: reads the pipe until EOF, YK_TIMEOUT_MS or a full buffer, then
 * SIGKILLs and reaps the child. Errors from ykchalresp are logged (sanitized).
 *
 * On success writes RESP_HEX_LEN hex chars + NUL to resp.
 * Returns 0 on success, 1 if ykchalresp exited with an error (retryable, e.g. key
 * busy), -1 otherwise (timeout, exec failure, bad output: not worth retrying). */
static int yk_challenge(pam_handle_t *pamh, const struct passwd *pw, const char *chal,
                        char resp[RESP_HEX_LEN + 1])
{
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        pam_syslog(pamh, LOG_ERR, "pipe: %m");
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        pam_syslog(pamh, LOG_ERR, "fork: %m");
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull < 0 || dup2(devnull, 0) < 0 || dup2(pfd[1], 1) < 0 || dup2(pfd[1], 2) < 0)
            _exit(127);
        close_range(3, ~0U, 0); /* don't leak the display manager's fds */
        if (geteuid() == 0 && initgroups(pw->pw_name, pw->pw_gid) != 0)
            _exit(127);
        if (setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0)
            _exit(127);
        if (pw->pw_uid != 0 && setuid(0) != -1)
            _exit(127);
        char *const argv[] = { "ykchalresp", YK_SLOT, "-x", (char *)chal, NULL };
        char *const envp[] = { "PATH=/usr/bin:/bin", NULL };
        execve(YKCHALRESP_PATH, argv, envp);
        _exit(127);
    }
    close(pfd[1]);

    char out[128];
    size_t got = 0;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int rc = -1;
    for (;;) {
        long left = YK_TIMEOUT_MS - ms_since(&t0);
        if (left <= 0) {
            pam_syslog(pamh, LOG_ERR, "ykchalresp timed out (touch required on slot?)");
            break;
        }
        struct pollfd p = { .fd = pfd[0], .events = POLLIN };
        int pr = poll(&p, 1, (int)left);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0)
            continue; /* timeout handled at loop top */
        ssize_t r = read(pfd[0], out + got, sizeof(out) - 1 - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            rc = 0; /* EOF */
            break;
        }
        got += (size_t)r;
        if (got == sizeof(out) - 1)
            break;
    }
    close(pfd[0]);
    kill(pid, SIGKILL); /* no-op if already exited */

    int status;
    pid_t w;
    while ((w = waitpid(pid, &status, 0)) < 0 && errno == EINTR)
        ;
    /* ECHILD: the host process reaped it; the decrypt step still validates the response. */
    while (got > 0 && (out[got - 1] == '\n' || out[got - 1] == '\r'))
        got--;
    if (w == pid && !(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
        /* On failure the output is only ykchalresp's error text (stderr shares the pipe). */
        for (size_t i = 0; i < got; i++)
            if (!isprint((unsigned char)out[i]))
                out[i] = ' ';
        pam_syslog(pamh, LOG_ERR, "ykchalresp failed (%s %d): %.*s",
                   WIFEXITED(status) ? "exit" : "signal",
                   WIFEXITED(status) ? WEXITSTATUS(status) : WTERMSIG(status), (int)got, out);
        rc = (rc == 0 && WIFEXITED(status) && WEXITSTATUS(status) != 127) ? 1 : -1;
    }
    if (rc == 0 && got != RESP_HEX_LEN) {
        pam_syslog(pamh, LOG_ERR, "ykchalresp: unexpected output");
        rc = -1;
    }
    if (rc == 0) {
        memcpy(resp, out, RESP_HEX_LEN);
        resp[RESP_HEX_LEN] = '\0';
    }
    explicit_bzero(out, sizeof(out));
    return rc;
}

/* Decrypt `in` as produced by `openssl enc -aes-256-cbc -pbkdf2 -iter PBKDF2_ITER
 * -salt` with passphrase `pass`. Input layout: "Salted__" | 8-byte salt | ciphertext.
 * Key (32 bytes) and IV (16 bytes) come from PBKDF2-HMAC-SHA256(pass, salt).
 * outcap must be >= inlen. Returns the plaintext length, or -1 on malformed input
 * or bad padding (usually a wrong key; the caller still checks MAGIC). */
static int decrypt(const char *pass, const unsigned char *in, size_t inlen,
                   unsigned char *out, size_t outcap)
{
    if (inlen < 32 || (inlen - 16) % 16 || memcmp(in, "Salted__", 8) || outcap < inlen)
        return -1;
    unsigned char kiv[48];
    int len = -1, l1 = 0, l2 = 0;
    EVP_CIPHER_CTX *ctx = NULL;
    if (PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), in + 8, 8, PBKDF2_ITER, EVP_sha256(),
                          sizeof(kiv), kiv) == 1 &&
        (ctx = EVP_CIPHER_CTX_new()) != NULL &&
        EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, kiv, kiv + 32) == 1 &&
        EVP_DecryptUpdate(ctx, out, &l1, in + 16, (int)(inlen - 16)) == 1 &&
        EVP_DecryptFinal_ex(ctx, out + l1, &l2) == 1)
        len = l1 + l2;
    EVP_CIPHER_CTX_free(ctx);
    explicit_bzero(kiv, sizeof(kiv));
    return len;
}

/* PAM auth hook. Reads the user's secret.enc (as the user), gets the challenge
 * response from the YubiKey (retrying while the key is busy), decrypts the
 * keyring password and stores it as PAM_AUTHTOK for later modules such as
 * pam_gnome_keyring.so. Module arguments are ignored.
 * Returns PAM_SUCCESS when PAM_AUTHTOK was set, PAM_IGNORE on every failure
 * so the login is never blocked. All secret buffers are wiped before return. */
PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)flags;
    (void)argc;
    (void)argv;
    const char *user = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user || !*user)
        return PAM_IGNORE;
    struct passwd *pw = getpwnam(user);
    if (!pw)
        return PAM_IGNORE;

    char path[4096];
#ifdef TEST_SECRET_PATH
    snprintf(path, sizeof(path), "%s", TEST_SECRET_PATH);
#else
    if (snprintf(path, sizeof(path), "%s/%s", pw->pw_dir, SECRET_REL) >= (int)sizeof(path))
        return PAM_IGNORE;
#endif

    int dumpable = prctl(PR_GET_DUMPABLE);
    prctl(PR_SET_DUMPABLE, 0); /* keep secrets out of core dumps while we hold them */

    unsigned char blob[MAX_BLOB];
    unsigned char plain[MAX_BLOB + 1];
    char resp[RESP_HEX_LEN + 1] = "";
    int ret = PAM_IGNORE;
    struct privs saved;
    ssize_t n = -1;

    if (drop_privs(pamh, pw, &saved) == 0)
        n = read_blob(pamh, pw, path, blob, sizeof(blob));
    if (restore_privs(pamh, &saved) != 0 || n <= 0)
        goto out; /* n == 0: no secret file, normal password login */

    if ((size_t)n <= CHAL_HEX_LEN || blob[CHAL_HEX_LEN] != '\n') {
        pam_syslog(pamh, LOG_ERR, "%s: malformed", path);
        goto out;
    }
    for (int i = 0; i < CHAL_HEX_LEN; i++)
        if (!isxdigit(blob[i])) {
            pam_syslog(pamh, LOG_ERR, "%s: malformed challenge", path);
            goto out;
        }
    blob[CHAL_HEX_LEN] = '\0';

    int yk = yk_challenge(pamh, pw, (const char *)blob, resp);
    for (int i = 1; yk == 1 && i <= YK_RETRIES; i++) {
        struct timespec d = { 0, YK_RETRY_DELAY_MS * 1000000L };
        nanosleep(&d, NULL);
        if ((yk = yk_challenge(pamh, pw, (const char *)blob, resp)) == 0)
            pam_syslog(pamh, LOG_INFO, "ykchalresp succeeded on retry %d", i);
    }
    if (yk != 0)
        goto out;

    int len = decrypt(resp, blob + CHAL_HEX_LEN + 1, (size_t)n - CHAL_HEX_LEN - 1,
                      plain, sizeof(plain) - 1);
    if (len < MAGIC_LEN || memcmp(plain, MAGIC, MAGIC_LEN) != 0) {
        pam_syslog(pamh, LOG_ERR, "decryption failed (wrong YubiKey?)");
        goto out;
    }
    len -= MAGIC_LEN;
    memmove(plain, plain + MAGIC_LEN, (size_t)len);
    while (len > 0 && (plain[len - 1] == '\n' || plain[len - 1] == '\r'))
        len--;
    plain[len] = '\0';
    if (len == 0 || strlen((char *)plain) != (size_t)len) {
        pam_syslog(pamh, LOG_ERR, "decrypted secret is empty or contains NUL");
        goto out;
    }
    if (pam_set_item(pamh, PAM_AUTHTOK, plain) != PAM_SUCCESS) {
        pam_syslog(pamh, LOG_ERR, "pam_set_item(PAM_AUTHTOK) failed");
        goto out;
    }
    pam_syslog(pamh, LOG_INFO, "PAM_AUTHTOK set for %s", user);
    ret = PAM_SUCCESS;

out:
    explicit_bzero(blob, sizeof(blob));
    explicit_bzero(plain, sizeof(plain));
    explicit_bzero(resp, sizeof(resp));
    if (dumpable >= 0)
        prctl(PR_SET_DUMPABLE, dumpable);
    return ret;
}

/* PAM setcred hook: this module establishes no credentials; always succeeds so
 * an `auth` stack entry does not fail the setcred phase. */
PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
