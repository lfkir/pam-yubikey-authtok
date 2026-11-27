/* Drive pam_authenticate for <service> in <confdir> as <user>; print the result name. */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Any prompt means the module did not set PAM_AUTHTOK. */
static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *d)
{
    (void)msg;
    (void)d;
    *resp = calloc((size_t)n, sizeof(**resp));
    for (int i = 0; i < n; i++)
        (*resp)[i].resp = strdup("PROMPTED");
    return PAM_SUCCESS;
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    struct pam_conv c = { conv, NULL };
    pam_handle_t *h;
    if (pam_start_confdir(argv[2], argv[3], &c, argv[1], &h) != PAM_SUCCESS)
        return 2;
    int r = pam_authenticate(h, 0);
    puts(pam_strerror(h, r));
    pam_end(h, r);
    return 0;
}
