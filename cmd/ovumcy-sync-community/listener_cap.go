package main

import (
	"net"
	"sync"
)

// maxOpenConnections bounds the client connections open at once, so a flood of
// them cannot exhaust file descriptors or memory. A connection past it is
// closed at once.
const maxOpenConnections = 1000

// cappedListener closes connections past its cap. Connections from the host
// itself are counted apart, so clients that hold every slot cannot starve the
// container healthcheck, which probes over loopback. It closes rather than
// waits for a slot: Accept has to keep running to see the probe at all.
type cappedListener struct {
	net.Listener
	clients, local chan struct{}
	isLocal        func(net.Addr) bool
}

func listenCapped(addr string, limit int) (*cappedListener, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &cappedListener{
		Listener: listener,
		clients:  make(chan struct{}, limit),
		local:    make(chan struct{}, limit),
		isLocal:  isLoopbackAddr,
	}, nil
}

func isLoopbackAddr(addr net.Addr) bool {
	tcp, ok := addr.(*net.TCPAddr)
	return ok && tcp.IP.IsLoopback()
}

func (l *cappedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		slots := l.clients
		if l.isLocal(conn.RemoteAddr()) {
			slots = l.local
		}
		select {
		case slots <- struct{}{}:
			return &cappedConn{TCPConn: conn.(*net.TCPConn), release: func() { <-slots }}, nil
		default:
			_ = conn.Close()
		}
	}
}

// cappedConn embeds the concrete type: net/http looks for CloseWrite on the
// connection to deliver an early refusal before it closes.
type cappedConn struct {
	*net.TCPConn
	releaseOnce sync.Once
	release     func()
}

func (c *cappedConn) Close() error {
	err := c.TCPConn.Close()
	c.releaseOnce.Do(c.release)
	return err
}
