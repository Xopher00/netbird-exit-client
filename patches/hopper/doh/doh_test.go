package doh

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeResolver answers HTTPS with the key when given and A 127.0.0.1 for every name.
func fakeResolver(t *testing.T, key []byte) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var q dns.Msg
		if r.Method != http.MethodPost || q.Unpack(body) != nil || q.Id != 0 {
			http.Error(w, "want a POST with id 0", 400)
			return
		}
		m := new(dns.Msg)
		m.SetReply(&q)
		qn := q.Question[0]
		hdr := dns.RR_Header{Name: qn.Name, Class: dns.ClassINET, Ttl: 300, Rrtype: qn.Qtype}
		switch {
		case qn.Name == "nothing.example.":
			m.Rcode = dns.RcodeNameError
		case qn.Qtype == dns.TypeHTTPS:
			h := &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr, Priority: 1, Target: "."}}
			if key != nil {
				h.Value = []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: key}}
			}
			m.Answer = append(m.Answer, h)
		case qn.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: net.IPv4(127, 0, 0, 1)})
		}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	oldR, oldRoots := resolvers, dohRoots
	resolvers, dohRoots = []string{srv.URL + "/dns-query"}, pool
	mu.Lock()
	cache = map[string]Entry{}
	mu.Unlock()
	t.Cleanup(func() { resolvers, dohRoots = oldR, oldRoots })
}

var plain = (&net.Dialer{}).DialContext

func TestLookupGivesAddressesAndKey(t *testing.T) {
	fakeResolver(t, []byte{1, 2, 3})
	e, err := Lookup(context.Background(), plain, "any.example")
	if err != nil || e.KeyErr != nil || len(e.IPs) != 1 || e.IPs[0] != "127.0.0.1" || string(e.ECH) != "\x01\x02\x03" {
		t.Fatalf("got %+v, %v", e, err)
	}
}

// With every resolver failing there is no answer: the name never goes to the network's own DNS.
func TestNoResolverNoAnswer(t *testing.T) {
	fakeResolver(t, nil)
	resolvers = []string{"https://127.0.0.1:1/dns-query"}
	if _, err := Lookup(context.Background(), plain, "any.example"); err == nil || !strings.Contains(err.Error(), "dns over https") {
		t.Fatalf("want the lookup's failure, got %v", err)
	}
}

// NXDOMAIN is an answer the app must get, with the id it asked with.
func TestExchangeKeepsNXDOMAINAndTheID(t *testing.T) {
	fakeResolver(t, nil)
	m := new(dns.Msg)
	m.SetQuestion("nothing.example.", dns.TypeA)
	m.Id = 4242
	r, err := Exchange(context.Background(), client(plain, true), resolvers[0], m)
	if err != nil || r.Rcode != dns.RcodeNameError || r.Id != 4242 {
		t.Fatalf("got %v, %v", r, err)
	}
}

// A name looked up once is still reached when every resolver fails later, as on a network that blocks them, with
// its key; a key a server sent back is what is kept.
func TestKeptAnswerServesWhenResolversFail(t *testing.T) {
	fakeResolver(t, []byte{1, 2, 3})
	t.Setenv(EnvKept, filepath.Join(t.TempDir(), "doh.json"))
	if _, err := Lookup(context.Background(), plain, "own.example"); err != nil {
		t.Fatal(err)
	}
	SetKey("own.example", []byte{9})
	resolvers = []string{"https://127.0.0.1:1/dns-query"}
	mu.Lock()
	cache = map[string]Entry{}
	mu.Unlock()
	e, err := Lookup(context.Background(), plain, "own.example")
	if err != nil || len(e.IPs) != 1 || e.IPs[0] != "127.0.0.1" || string(e.ECH) != "\x09" {
		t.Fatalf("want the kept answer with the server's key, got %+v, %v", e, err)
	}
	if _, err := Lookup(context.Background(), plain, "never.example"); err == nil {
		t.Fatal("a name never looked up has no kept answer")
	}
}

// One resolver is asked while it answers in time; a silent one is joined by the next after nextAfter.
func TestResolversAskedInTurn(t *testing.T) {
	fakeResolver(t, nil)
	answering := resolvers[0]
	var silentHits atomic.Int32
	silent := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		silentHits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body) // the server sees the client leave only once the body is read
		<-r.Context().Done()
	}))
	t.Cleanup(silent.Close)
	dohRoots.AddCert(silent.Certificate())
	old := nextAfter
	nextAfter = 50 * time.Millisecond
	t.Cleanup(func() { nextAfter = old })
	m := new(dns.Msg)
	m.SetQuestion("any.example.", dns.TypeA)

	resolvers = []string{answering, silent.URL + "/dns-query"}
	if _, err := Resolve(context.Background(), plain, m); err != nil || silentHits.Load() != 0 {
		t.Fatalf("an answer from the first should ask no other: err %v, second asked %d times", err, silentHits.Load())
	}

	resolvers = []string{silent.URL + "/dns-query", answering}
	start := time.Now()
	if _, err := Resolve(context.Background(), plain, m); err != nil {
		t.Fatalf("the second should answer: %v", err)
	}
	if took := time.Since(start); took < nextAfter || took > 2*time.Second {
		t.Fatalf("the second joined after %v, want after %v and well before the timeout", took, nextAfter)
	}
}

// Go's resolver gets its answers over DNS over HTTPS through Resolver.
func TestResolverAnswersOverDoH(t *testing.T) {
	fakeResolver(t, nil)
	ips, err := Resolver(plain).LookupHost(context.Background(), "any.example")
	if err != nil || len(ips) != 1 || ips[0] != "127.0.0.1" {
		t.Fatalf("got %v, %v", ips, err)
	}
}

func TestResolverStopsWhenItsCallerCancels(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	oldR, oldRoots := resolvers, dohRoots
	resolvers, dohRoots = []string{srv.URL + "/dns-query"}, pool
	t.Cleanup(func() { resolvers, dohRoots = oldR, oldRoots })

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if _, err := Resolver(plain).LookupHost(ctx, "hangs.example"); err == nil {
		t.Fatal("want an error")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the lookup ran %v after its caller cancelled", took)
	}
}
