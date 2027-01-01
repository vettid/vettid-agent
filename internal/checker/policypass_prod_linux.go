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
// the package check of the system's manager, the agent's own build (build), and each pairing's subgid scan
// of its member (made once for the pass's two checks, as the scanner keeps
// its answer).
func ProdPassEnv(build string, logf func(format string, a ...any)) *PassEnv {
	e, _ := prodPassEnv(build, logf)
	return e
}

// scannerSet keeps each pairing's subgid scanner for one run of the pass: the
// two checks of the run share it (it keeps its answer), and the next run, a
// rerun after what was read changed, gets new ones (Reset), so that it reads
// the files again.
type scannerSet struct {
	mu sync.Mutex
	m  map[string]*SubgidScanner
}

func (s *scannerSet) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = map[string]*SubgidScanner{}
}

func (s *scannerSet) For(p *Pairing) *SubgidScanner {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*SubgidScanner{}
	}
	sc := s.m[p.Name]
	if sc == nil {
		sc = NewSubgidScanner(p.Member)
		s.m[p.Name] = sc
	}
	return sc
}

func prodPassEnv(build string, logf func(format string, a ...any)) (*PassEnv, *scannerSet) {
	in := DefaultInputs()
	pkg := NewPkgChecker()
	helpers := HelperPrograms()
	scanners := &scannerSet{}
	return &PassEnv{
		NewRun:       scanners.Reset,
		State:        &PassState{Chain: StateChain()},
		Root:         Chain{Start: "/", Rel: []string{"etc", "vettid-agent"}},
		PairingChain: AdminChain,
		GID:          channel.ConnectorGID,
		Member: func(n string) (uint32, error) {
			c, err := channel.ReadServiceConfig(n)
			return c.MemberUID, err
		},
		Base: func(p *Pairing) func(context.Context) AdminPolicy {
			return PolicyBaseScan(in, SubgidPath, NsswitchPath, polkitscan.OSSource{}, scanners.For(p))
		},
		Build:   build,
		Round:   func(ctx context.Context) *PkgRound { return pkg.PackageRound(ctx, in, helpers) },
		Boot:    BootID,
		BootNow: Boottime,
		Wall:    time.Now,
		Wait:    sleepCtx,
		Logf:    logf,
	}, scanners
}
