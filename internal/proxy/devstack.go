//go:build devstack

package proxy

import "crypto/x509"

// DevstackHost returns o pointed at a test host: the proxy dials addr in
// place of the bound host's address, and trusts roots in place of the
// system's; the TLS name and Host stay the bound host's. It exists only
// with the `devstack` build tag, which release builds never carry (the
// release check refuses a binary built with any tag), for
// internal/devstack's tests: the connector itself never calls it (chosen;
// not in the spec).
func DevstackHost(o Options, roots *x509.CertPool, addr string) Options {
	o.roots, o.dialAddr = roots, addr
	return o
}
