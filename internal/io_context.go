// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"context"
	"fmt"
	"time"
)

type readDeadlineConn interface {
	SetReadDeadline(time.Time) error
	Read([]byte) (int, error)
}

type writeDeadlineConn interface {
	SetWriteDeadline(time.Time) error
	Write([]byte) (int, error)
}

func readWithContext(ctx context.Context, conn readDeadlineConn, buffer []byte, timeout time.Duration) (int, error) {
	var n int
	err := readWithContextFunc(ctx, timeout, conn.SetReadDeadline, func() error {
		var err error
		n, err = conn.Read(buffer)
		return err
	})
	return n, err
}

func readWithContextFunc(ctx context.Context, timeout time.Duration, setDeadline func(time.Time) error, read func() error) error {
	finish, err := setDeadlineOnContext(ctx, time.Now().Add(timeout), setDeadline)
	if err != nil {
		return err
	}
	readErr := read()
	if deadlineErr := finish(); deadlineErr != nil {
		return fmt.Errorf("stop read after cancellation: %w", deadlineErr)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return readErr
}

func writeWithContext(ctx context.Context, conn writeDeadlineConn, payload []byte, timeout time.Duration) (int, error) {
	finish, err := setDeadlineOnContext(ctx, time.Now().Add(timeout), conn.SetWriteDeadline)
	if err != nil {
		return 0, err
	}
	n, writeErr := conn.Write(payload)
	if deadlineErr := finish(); deadlineErr != nil {
		return n, fmt.Errorf("stop write after cancellation: %w", deadlineErr)
	}
	if ctx.Err() != nil {
		return n, ctx.Err()
	}
	return n, writeErr
}

func setDeadlineOnContext(ctx context.Context, deadline time.Time, setDeadline func(time.Time) error) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := setDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set I/O deadline: %w", err)
	}

	callbackResult := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		callbackResult <- setDeadline(time.Now())
	})
	return func() error {
		if stop() {
			return nil
		}
		if err := <-callbackResult; err != nil {
			return fmt.Errorf("set deadline after context cancellation: %w", err)
		}
		return nil
	}, nil
}
