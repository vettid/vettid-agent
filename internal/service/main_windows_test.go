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
		removed, before, after := "", int64(0), int64(0)
		if err != nil && folder != "" {
			if _, serr := os.Stat(folder); serr == nil {
				before = dirSizeMB(folder)
				// What is in use (the loaded registry hive) stays; the rest goes.
				removed = errString(os.RemoveAll(folder))
				after = dirSizeMB(folder)
			}
		}
		fmt.Fprintf(os.Stderr, "probe profile retry sid=%q folder=%q profile_deleted=%q folder_remove=%q size_mb_before=%d size_mb_after=%d\n", sid, folder, errString(err), removed, before, after)
	}
	os.Exit(code)
}
