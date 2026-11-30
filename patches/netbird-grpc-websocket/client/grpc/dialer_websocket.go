package grpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"time"

	"github.com/coder/websocket"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	grpcbackoff "google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials/insecure"

	nbnet "github.com/netbirdio/netbird/client/net"
	"github.com/netbirdio/netbird/hopper/ech"
	"github.com/netbirdio/netbird/util/embeddedroots"
	"github.com/netbirdio/netbird/util/wsproxy"
)

// reconnectParams keeps gRPC's defaults except the wait: its 120 s leaves a client waiting long after a sleeping server
// wakes. WithConnectParams replaces the dial time too; without MinConnectTimeout a dial gets only the backoff, 1 s at first.
var reconnectParams = grpc.ConnectParams{
	Backoff:           grpcbackoff.Config{BaseDelay: time.Second, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 30 * time.Second},
	MinConnectTimeout: 20 * time.Second,
}

// withWebSocket carries gRPC inside the server's WebSocket wrapper when NB_GRPC_WEBSOCKET=true, for a proxy that does
// not pass HTTP/2. Its dialer goes last because gRPC uses the last one, and it takes over the sweeper's job too.
func withWebSocket(opts, extraOpts []grpc.DialOption, tlsEnabled bool, component string) []grpc.DialOption {
	if os.Getenv("NB_GRPC_WEBSOCKET") != "true" || runtime.GOOS == "js" {
		return opts
	}
	opts[0] = grpc.WithTransportCredentials(insecure.NewCredentials())
	dialer := webSocketDialer(tlsEnabled, component)
	for _, o := range extraOpts {
		if so, ok := o.(sweeperOption); ok {
			dialer = sweptDialer(so.sweeper, dialer)
		}
	}
	return append(opts, grpc.WithContextDialer(dialer))
}

// sweeperOption is the dial option WithSweeper returns; it carries the sweeper so withWebSocket can find it.
type sweeperOption struct {
	grpc.DialOption
	sweeper Sweeper
}

func webSocketDialer(tlsEnabled bool, component string) func(context.Context, string) (net.Conn, error) {
	scheme := "ws"
	if tlsEnabled {
		scheme = "wss"
	}
	certPool, err := x509.SystemCertPool()
	if err != nil || certPool == nil {
		certPool = embeddedroots.Get()
	}
	// nbnet's dialer protects the socket on Android, so the control connection never runs inside the tunnel it controls.
	nbDialer := nbnet.NewDialer()
	transport := &http.Transport{
		DialContext:     nbDialer.DialContext,
		TLSClientConfig: &tls.Config{RootCAs: certPool},
	}
	if tlsEnabled {
		transport.DialTLSContext = ech.TLSDialer(nbDialer.DialContext, "", &tls.Config{RootCAs: certPool, NextProtos: []string{"http/1.1"}})
	}
	httpClient := &http.Client{Transport: transport}
	return func(ctx context.Context, addr string) (net.Conn, error) {
		c, _, err := websocket.Dial(ctx, scheme+"://"+addr+wsproxy.ProxyPath+component, &websocket.DialOptions{HTTPClient: httpClient})
		if err != nil {
			return nil, fmt.Errorf("websocket dial: %w", err)
		}
		c.SetReadLimit(-1)
		log.Infof("gRPC to %s goes through a WebSocket", addr)
		// The connection outlives the dial's 30 s timeout context.
		return websocket.NetConn(context.Background(), c, websocket.MessageBinary), nil
	}
}

// sweptDialer registers dial's connections and dials with the sweeper, for the TCP dialer and the WebSocket one.
func sweptDialer(sweeper Sweeper, dial func(context.Context, string) (net.Conn, error)) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		d := sweeper.StartDial(ctx)
		defer d.Release()
		conn, err := dial(d.Ctx(), addr)
		if err != nil {
			return nil, err
		}
		return d.WrapConn(conn)
	}
}
