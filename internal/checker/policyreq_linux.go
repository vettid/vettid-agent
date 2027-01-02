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
// If req/ already holds a request (one the oneshot's own reader counts, for
// this or any pairing), none is written: the pass that request starts answers
// both, and a service that never starts does not gather one more file at each
// ask. An entry that reader discards is not a request.
//
// A valid request that no pass can remove is taken for a pending one too, so
// while it stands no request is written: the helper's check is made by the
// next pass, which the wait of the pass that could not empty req/ lets start
// within a minute (chosen; not in the spec). RequestPolicyPass can't tell
// that request from one the next pass is about to serve, without removing it.
func RequestPolicyPass(ch Chain) error { return requestPass(ch, PolicyCheckQuarantine) }

// RequestPairingPass is RequestPolicyPass for a pairing's own folder (§3.1):
// tmp/req-<id> renamed to req/<id>, none if req/ already holds a request.
func RequestPairingPass(ch Chain) error { return requestPass(ch, []string{StateName, QuarantineName}) }

func requestPass(ch Chain, quarantine []string) error {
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
	if len(listRequests(ch, quarantine, req, ch.Owner)) > 0 {
		return nil
	}
	return WriteFileAt(tmp, "req-"+id, req, id, RequestBody(id))
}

// PendingPolicyRequests lists the requests in the policy-check folder ch's
// req/ (open as req) that the oneshot's own reader takes, by id. Like that
// reader, it removes an entry that is not a valid request.
func PendingPolicyRequests(ch Chain, req int) []string {
	return listRequests(ch, PolicyCheckQuarantine, req, ch.Owner)
}
