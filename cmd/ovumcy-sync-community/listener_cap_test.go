package main

import (
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
)

// answered sends one request on a new connection and reports whether a
// response came back; the connection stays open either way.
func answered(t *testing.T, addr string) (net.Conn, bool) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	// A refused connection may fail on the write or on the read.
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: sync.test\r\n\r\n"); err != nil {
		return conn, false
	}
	n, _ := conn.Read(make([]byte, 512))
	return conn, n > 0
}

// Past the cap a client connection is closed, a connection from the host
// itself is still served, and a slot is free again once its connection ends.
func TestListenerServesNoMoreThanItsCap(t *testing.T) {
	listener, err := listenCapped("127.0.0.1:0", 2)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	// Every test connection comes from loopback; the flag says which are
	// treated as the host's own.
	var local atomic.Bool
	listener.isLocal = func(net.Addr) bool { return local.Load() }
	server := newHTTPServer(config.Config{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	addr := listener.Addr().String()

	first, ok := answered(t, addr)
	if !ok {
		t.Fatal("the first connection was not served")
	}
	if _, ok := answered(t, addr); !ok {
		t.Fatal("the second connection was not served")
	}
	if _, ok := answered(t, addr); ok {
		t.Fatal("a connection over the cap was served")
	}

	local.Store(true)
	if _, ok := answered(t, addr); !ok {
		t.Fatal("the host's own connection was refused while clients hold every slot")
	}
	local.Store(false)

	_ = first.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := answered(t, addr); ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no connection was served after one closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// net/http closes a connection twice on some paths; the slot is freed once.
func TestCappedConnectionFreesItsSlotOnce(t *testing.T) {
	listener, err := listenCapped("127.0.0.1:0", 2)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	accept := func() net.Conn {
		t.Helper()
		client, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })
		conn, err := listener.Accept()
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	first := accept()
	accept()
	if _, ok := first.(interface{ CloseWrite() error }); !ok {
		t.Fatal("net/http needs CloseWrite to deliver a refusal before it closes")
	}
	_ = first.Close()
	_ = first.Close()
	if held := len(listener.local); held != 1 {
		t.Fatalf("%d slots held after one of two connections closed, want 1", held)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for address, want := range map[string]bool{"127.0.0.1": true, "::1": true, "::ffff:127.0.0.1": true, "172.18.0.2": false, "203.0.113.7": false} {
		if got := isLoopbackAddr(&net.TCPAddr{IP: net.ParseIP(address)}); got != want {
			t.Errorf("%s: got %v, want %v", address, got, want)
		}
	}
	if isLoopbackAddr(&net.UnixAddr{}) {
		t.Error("a non-TCP address is not loopback")
	}
}

func TestListenCappedReportsAnUnusableAddress(t *testing.T) {
	if _, err := listenCapped("127.0.0.1:not-a-port", 1); err == nil {
		t.Fatal("expected an error for an unusable address")
	}
}
