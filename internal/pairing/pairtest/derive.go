package pairtest

import (
	"bytes"
	"runtime/debug"
	"sync"

	"github.com/vettid/vettid-vault/vms/paircode"
)

// derived holds the derivations done so far, by their inputs: Argon2id
// at full cost is slow under the race detector, and a vault and a
// device here derive the same values from the same code.
var derived sync.Map // string -> []byte

// Tag is paircode.Tag, run once per distinct input; each call returns a
// copy, which the caller may wipe.
func Tag(purpose, relay string, code, saltR []byte) ([]byte, error) {
	return derive("tag", purpose, relay, code, saltR, paircode.Tag)
}

// X is paircode.X, run once per distinct input; each call returns a
// copy, which the caller may wipe.
func X(purpose, relay string, code, saltC []byte) ([]byte, error) {
	return derive("x", purpose, relay, code, saltC, paircode.X)
}

func derive(kind, purpose, relay string, code, salt []byte, f func(string, string, []byte, []byte) ([]byte, error)) ([]byte, error) {
	var k bytes.Buffer
	for _, p := range [][]byte{[]byte(kind), []byte(purpose), []byte(relay), code, salt} {
		k.WriteByte(byte(len(p)))
		k.Write(p)
	}
	key := k.String()
	if v, ok := derived.Load(key); ok {
		return bytes.Clone(v.([]byte)), nil
	}
	out, err := f(purpose, relay, code, salt)
	// The 256 MiB block goes back before the next derivation.
	debug.FreeOSMemory()
	if err != nil {
		return nil, err
	}
	derived.Store(key, bytes.Clone(out))
	return out, nil
}
