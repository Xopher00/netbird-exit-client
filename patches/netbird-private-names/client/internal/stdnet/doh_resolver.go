package stdnet

import (
	"net"

	nbnet "github.com/netbirdio/netbird/client/net"
	"github.com/netbirdio/netbird/hopper/doh"
)

func resolverFor(r *net.Resolver) *net.Resolver {
	if r != nil {
		return r
	}
	return doh.Resolver(nbnet.NewDialer().DialContext)
}
