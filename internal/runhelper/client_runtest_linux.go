//go:build linux && runtest

package runhelper

import (
	"context"
	"net"
)

// NewClientOn is a client on a connection the test made, a fake helper's
// other end, for the connector's tests without root (-tags runtest).
func NewClientOn(ctx context.Context, uc *net.UnixConn) (*Client, error) {
	return newClient(ctx, uc)
}
