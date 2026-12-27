package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
)

// answersWithin sends one request on conn and reports whether a response
// arrived in time.
func answersWithin(t *testing.T, conn net.Conn, wait time.Duration) bool {
	t.Helper()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: sync.test\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	return readsWithin(t, conn, wait)
}

func readsWithin(t *testing.T, conn net.Conn, wait time.Duration) bool {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	_, err := conn.Read(make([]byte, 512))
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return false
	}
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return true
}

// At the cap a further connection is not served, and it is served as soon as
// an open one ends: the cap delays a client, it never refuses one.
func TestListenerServesNoMoreThanItsCap(t *testing.T) {
	listener, err := listenCapped("127.0.0.1:0", 2)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := newHTTPServer(config.Config{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()

	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	first, second := dial(), dial()
	for _, conn := range []net.Conn{first, second} {
		if !answersWithin(t, conn, 5*time.Second) {
			t.Fatal("a connection under the cap was not served")
		}
	}
	third := dial()
	if answersWithin(t, third, 300*time.Millisecond) {
		t.Fatal("a connection over the cap was served")
	}
	_ = first.Close()
	if !readsWithin(t, third, 5*time.Second) {
		t.Fatal("the waiting connection was not served after one closed")
	}

	// Second and third fill the cap again, so Accept is waiting for a slot;
	// closing the server must still end Serve.
	_ = server.Close()
	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Close at the cap")
	}
}

// net/http closes a connection twice on some paths; the slot is freed once.
func TestCappedConnectionFreesItsSlotOnce(t *testing.T) {
	listener, err := listenCapped("127.0.0.1:0", 1)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = client.Close() }()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if _, ok := conn.(interface{ CloseWrite() error }); !ok {
		t.Fatal("net/http needs CloseWrite to deliver a refusal before it closes")
	}
	_ = conn.Close()
	closedTwice := make(chan struct{})
	go func() { _ = conn.Close(); close(closedTwice) }()
	select {
	case <-closedTwice:
	case <-time.After(5 * time.Second):
		t.Fatal("a second Close blocked")
	}
	_ = listener.Close()
	if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close: %v", err)
	}
}

func TestListenCappedReportsAnUnusableAddress(t *testing.T) {
	if _, err := listenCapped("127.0.0.1:not-a-port", 1); err == nil {
		t.Fatal("expected an error for an unusable address")
	}
}
