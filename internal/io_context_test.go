// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func TestReadWithContextCancelsBlockedUDPRead(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close UDP socket: %v", err)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	result := make(chan error, 1)
	reader := &signalReadConn{UDPConn: conn, started: started}
	go func() {
		_, err := readWithContext(ctx, reader, make([]byte, 64), time.Minute)
		result <- err
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("UDP read did not start")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("readWithContext() error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked UDP read did not stop after cancellation")
	}
}

func TestReadWithContextFuncCancelsBlockedProtocolRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	unblock := make(chan struct{})
	var once sync.Once
	result := make(chan error, 1)
	go func() {
		result <- readWithContextFunc(ctx, time.Minute, func(deadline time.Time) error {
			if time.Until(deadline) <= 0 {
				once.Do(func() { close(unblock) })
			}
			return nil
		}, func() error {
			close(started)
			<-unblock
			return os.ErrDeadlineExceeded
		})
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("protocol read did not start")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("readWithContextFunc() error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked protocol read did not stop after cancellation")
	}
}

func TestWriteWithContextCancelsBlockedTCPWrite(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn := &blockedWriteConn{started: make(chan struct{}), released: make(chan struct{})}
	result := make(chan error, 1)
	go func() {
		_, err := writeWithContext(ctx, conn, []byte("payload"), time.Minute)
		result <- err
	}()

	select {
	case <-conn.started:
	case <-time.After(time.Second):
		t.Fatal("TCP write did not start")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("writeWithContext() error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked TCP write did not stop after cancellation")
	}
}

func TestWriteWithContextPreservesPartialWriteCountOnError(t *testing.T) {
	wantErr := errors.New("partial write")
	conn := partialWriteConn{written: 3, err: wantErr}
	n, err := writeWithContext(context.Background(), conn, []byte("payload"), time.Second)
	if n != conn.written || !errors.Is(err, wantErr) {
		t.Fatalf("writeWithContext() = (%d, %v), want (%d, %v)", n, err, conn.written, wantErr)
	}
}

type signalReadConn struct {
	*net.UDPConn
	started chan struct{}
	once    sync.Once
}

func (c *signalReadConn) Read(buffer []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.UDPConn.Read(buffer)
}

type blockedWriteConn struct {
	started  chan struct{}
	released chan struct{}
	once     sync.Once
}

type partialWriteConn struct {
	written int
	err     error
}

func (partialWriteConn) SetWriteDeadline(time.Time) error { return nil }

func (c partialWriteConn) Write([]byte) (int, error) {
	return c.written, c.err
}

func (c *blockedWriteConn) SetWriteDeadline(deadline time.Time) error {
	if time.Until(deadline) < time.Second {
		c.once.Do(func() { close(c.released) })
	}
	return nil
}

func (c *blockedWriteConn) Write([]byte) (int, error) {
	close(c.started)
	<-c.released
	return 0, os.ErrDeadlineExceeded
}
