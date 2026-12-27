package main

import (
	"net"
	"sync"
)

// maxOpenConnections bounds the client connections served at once, so a flood
// of them cannot exhaust file descriptors or memory. Past it a new connection
// waits in the kernel's backlog until an open one ends.
const maxOpenConnections = 1000

// cappedListener accepts at most cap(slots) connections at a time.
type cappedListener struct {
	net.Listener
	slots     chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func listenCapped(addr string, limit int) (net.Listener, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &cappedListener{
		Listener: listener,
		slots:    make(chan struct{}, limit),
		closed:   make(chan struct{}),
	}, nil
}

func (l *cappedListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &cappedConn{TCPConn: conn.(*net.TCPConn), release: func() { <-l.slots }}, nil
}

func (l *cappedListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return l.Listener.Close()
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
