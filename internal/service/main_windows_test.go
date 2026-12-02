//go:build windows

package service

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

// leftProfiles is the SIDs of throwaway services whose profile was still
// in use when the service was deleted. A virtual account's profile stays
// in use for a while after its service goes, and each is over a gigabyte,
// so they are retried once the tests have run.
var (
	leftProfilesMu sync.Mutex
	leftProfiles   []string
)

// leftProfilesWait bounds the retry of all left-behind profiles together.
const leftProfilesWait = 4 * time.Minute

func TestMain(m *testing.M) {
	code := m.Run()
	leftProfilesMu.Lock()
	sids := append([]string(nil), leftProfiles...)
	leftProfilesMu.Unlock()
	end := time.Now().Add(leftProfilesWait)
	for _, sid := range sids {
		folder := profileFolder(sid)
		err := tryDeleteProfile(sid, time.Until(end))
		removed := ""
		if err != nil && folder != "" {
			if _, serr := os.Stat(folder); serr == nil {
				removed = errString(os.RemoveAll(folder))
			}
		}
		fmt.Fprintf(os.Stderr, "probe profile retry sid=%q folder=%q profile_deleted=%q folder_remove=%q\n", sid, folder, errString(err), removed)
	}
	os.Exit(code)
}
