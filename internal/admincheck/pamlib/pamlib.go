//go:build linux && cgo && pamlib

// Package pamlib calls the system's libpam, for the test that compares the
// PAM walk of internal/admincheck with libpam itself
// (TestWalkAgreesWithLibpam). It is built only with the pamlib tag and
// cgo, never into the agent.
package pamlib

/*
#cgo LDFLAGS: -lpam
#include <stdlib.h>
#include <security/pam_appl.h>

// noconv answers no question: none of the modules the test uses asks one,
// and a module that did would get no password.
static int noconv(int n, const struct pam_message **msg, struct pam_response **resp, void *data) {
	(void)n; (void)msg; (void)data;
	*resp = NULL;
	return PAM_CONV_ERR;
}

static int authenticate(const char *confdir, const char *service, const char *user) {
	struct pam_conv conv = { noconv, NULL };
	pam_handle_t *h = NULL;
	int rc = pam_start_confdir(service, user, &conv, confdir, &h);
	if (rc != PAM_SUCCESS) {
		return -1000 - rc;
	}
	rc = pam_authenticate(h, PAM_SILENT);
	pam_end(h, rc);
	return rc;
}
*/
import "C"

import "unsafe"

// Success is PAM_SUCCESS.
const Success = int(C.PAM_SUCCESS)

// Authenticate runs pam_authenticate for the service, its files read from
// confdir only, and gives libpam's result. A failure to start is below
// -1000.
func Authenticate(confdir, service, user string) int {
	cd, sv, us := C.CString(confdir), C.CString(service), C.CString(user)
	defer C.free(unsafe.Pointer(cd))
	defer C.free(unsafe.Pointer(sv))
	defer C.free(unsafe.Pointer(us))
	return int(C.authenticate(cd, sv, us))
}
