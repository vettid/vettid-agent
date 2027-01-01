//go:build linux

package checker

// The helper's request for a new pass of the policy-check oneshot
// (AGENT-LINUX-CHECKER §3.6, AGENT-LINUX-RUNTIME §11.4, "Who tries again"):
// the same request as §3.1's, written into the shared folder, with no result
// waited for. The helper never calls StartUnit and never uses the bus: the
// path unit vettid-policycheck-req.path starts the service when req/ is not
// empty, and the oneshot empties req/ at its start.

import "golang.org/x/sys/unix"

// RequestPolicyPass writes tmp/req-<id> in the policy-check folder ch (created
// O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600, holding {"v":1,"id":"<id>"}) and
// renames it to req/<id>, so a pass never sees a request half written
// (§3.1). ch's folders are walked with the same checks as every other
// chain: each is a folder of the right owner, closed to group and others.
func RequestPolicyPass(ch Chain) error {
	id, err := NewID()
	if err != nil {
		return err
	}
	tmp, err := ch.Open(TmpName)
	if err != nil {
		return err
	}
	defer unix.Close(tmp)
	req, err := ch.Open(ReqName)
	if err != nil {
		return err
	}
	defer unix.Close(req)
	return WriteFileAt(tmp, "req-"+id, req, id, RequestBody(id))
}
