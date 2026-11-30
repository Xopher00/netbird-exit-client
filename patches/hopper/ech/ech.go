// Package ech dials TLS with Encrypted Client Hello whenever the name publishes a key, looked up over DNS over HTTPS.
// Hopper's own hosts (NB_ECH_HOST, comma-separated) must publish one.
package ech

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/netbirdio/netbird/hopper/doh"
)

const EnvHost = "NB_ECH_HOST"

// lookup is doh.Lookup; a variable for tests.
var lookup = doh.Lookup

// On reports whether connections to host must use ECH.
func On(host string) bool {
	host = strings.TrimSuffix(host, ".")
	for _, want := range strings.Split(os.Getenv(EnvHost), ",") {
		want = strings.TrimSuffix(strings.TrimSpace(want), ".")
		if want != "" && strings.EqualFold(want, host) {
			return true
		}
	}
	return false
}

// TLSDialer returns a DialTLSContext for an http.Transport. name, when set, is the TLS server name the caller expects
// regardless of the address dialled.
func TLSDialer(dial doh.DialFunc, name string, base *tls.Config) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		return DialTLS(ctx, dial, addr, name, base)
	}
}

// DialTLS connects to addr with TLS for name (addr's host when empty), with ECH when name publishes a key. A name in
// NB_ECH_HOST without a key is refused, so it is never sent in clear.
func DialTLS(ctx context.Context, dial doh.DialFunc, addr, name string, base *tls.Config) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	name = cmp.Or(name, host)
	// An address as the name has nothing to look up, and TLS sends no name for it.
	var e doh.Entry
	if net.ParseIP(name) == nil {
		if e, err = keyed(ctx, dial, name, On(name) || On(host)); err != nil {
			return nil, err
		}
	}
	// A literal address is for this dial only: the cache keeps the name's DNS addresses, and a key that front sends
	// back is not cached for the name either, since it may not be the front DNS names.
	literal := net.ParseIP(host) != nil
	if literal {
		e.IPs = []string{host}
	}
	// Go fails a handshake whose ECH the server rejects; a server whose key changed sends the new one with that
	// refusal, and the same address is tried once with it.
	last := errors.New("no address")
	for _, ip := range e.IPs {
		addr := net.JoinHostPort(ip, port)
		c, err := attempt(ctx, dial, addr, tlsConfig(base, name, e.ECH))
		var rejected *tls.ECHRejectionError
		if errors.As(err, &rejected) && len(rejected.RetryConfigList) > 0 {
			e.ECH = rejected.RetryConfigList
			if !literal {
				doh.SetKey(name, e.ECH)
			}
			c, err = attempt(ctx, dial, addr, tlsConfig(base, name, e.ECH))
		}
		if err == nil {
			return c, nil
		}
		last = fmt.Errorf("tls handshake with %s at %s: %w", name, ip, err)
	}
	return nil, fmt.Errorf("connect %s: %w", name, last)
}

// keyed looks name up; for a required name, a missing key or a failed key lookup refuses before any connection.
func keyed(ctx context.Context, dial doh.DialFunc, name string, required bool) (doh.Entry, error) {
	e, err := lookup(ctx, dial, name)
	switch {
	case err != nil:
		return doh.Entry{}, err
	case required && e.KeyErr != nil:
		return doh.Entry{}, e.KeyErr
	case required && len(e.ECH) == 0:
		return doh.Entry{}, fmt.Errorf("%s publishes no ECH key; refusing a connection that would show its name", name)
	}
	return e, nil
}

// attempt dials addr and completes the TLS handshake, closing the socket when it fails.
func attempt(ctx context.Context, dial doh.DialFunc, addr string, cfg *tls.Config) (net.Conn, error) {
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}

// tlsConfig is base for name, with ECH, which needs TLS 1.3, when a key is given.
func tlsConfig(base *tls.Config, name string, ech []byte) *tls.Config {
	cfg := base.Clone()
	cfg.RootCAs = cmp.Or(cfg.RootCAs, doh.Roots())
	cfg.ServerName = name
	if len(ech) > 0 {
		cfg.MinVersion, cfg.EncryptedClientHelloConfigList = tls.VersionTLS13, ech
	}
	return cfg
}
