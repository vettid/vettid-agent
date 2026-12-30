//go:build linux

package checker

import (
	"context"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// ProdPassEnv is the pass as production has it: the pairings under
// /etc/vettid-agent, the record and markers under /var/lib/vettid-policycheck,
// the package check of the system's manager, and each pairing's subgid scan
// of its member (made once for the pass's two checks, as the scanner keeps
// its answer).
func ProdPassEnv(logf func(format string, a ...any)) *PassEnv {
	in := DefaultInputs()
	pkg := NewPkgChecker()
	helpers := HelperPrograms()
	var mu sync.Mutex
	scanners := map[string]*SubgidScanner{}
	return &PassEnv{
		State:        &PassState{Chain: StateChain()},
		Root:         Chain{Start: "/", Rel: []string{"etc", "vettid-agent"}},
		PairingChain: AdminChain,
		GID:          channel.ConnectorGID,
		Member: func(n string) (uint32, error) {
			c, err := channel.ReadServiceConfig(n)
			return c.MemberUID, err
		},
		Base: func(p *Pairing) func(context.Context) AdminPolicy {
			mu.Lock()
			defer mu.Unlock()
			sc := scanners[p.Name]
			if sc == nil {
				sc = NewSubgidScanner(p.Member)
				scanners[p.Name] = sc
			}
			return UnbuiltPolicyScan(in, SubgidPath, NsswitchPath, polkitscan.OSSource{}, sc)
		},
		Round:   func(ctx context.Context) *PkgRound { return pkg.PackageRound(ctx, in, helpers) },
		Boot:    BootID,
		BootNow: Boottime,
		Wall:    time.Now,
		Wait:    sleepCtx,
		Logf:    logf,
	}
}
