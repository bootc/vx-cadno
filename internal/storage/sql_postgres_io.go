// Copyright (C) 2026 Chris Boot
// Copyright (C) 2026 Vox Pupuli and contributors
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

package storage

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/driver/pgdriver"
)

// boundPostgresIO makes the caller's deadline the limit on every PostgreSQL
// read and write, and fallback the limit on those that have none.
//
// pgdriver applies whichever is sooner of the context's deadline and its own
// timeouts, 10s to read and 5s to write unless the DSN says otherwise. That cut
// short anything allowed longer: a wait for another replica's lock, a migration
// step, a sql_request_timeout_sec above 10 (#899). So openSQLDB turns the
// driver's timeouts off, and conf arrives here with 0 for each one the DSN did
// not set.
//
// Turning them off alone would be worse, because pgdriver runs COMMIT and
// ROLLBACK, reads result rows and closes statements with no context at all, and
// database/sql opens some connections without a deadline. Against a server that
// has stopped answering, each of those would wait for ever, some of them with a
// named lock held. For those calls the driver clears the connection's deadline,
// and postgresConn puts fallback in its place.
//
// The driver notices a deadline but not a cancellation. A wait for a lock is
// ended by hand (waitPostgresAdvisoryLock); any other statement already sent,
// a migration's included, runs on until it returns or its deadline passes.
func boundPostgresIO(conf *pgdriver.Config, fallback time.Duration) {
	// 0 in the DSN means "no timeout", which pgdriver parses to -1 and then adds
	// to the current time, so that every dial, read or write fails at once. Do
	// what was asked instead, within the caller's deadline.
	conf.DialTimeout = max(conf.DialTimeout, 0)
	conf.ReadTimeout = max(conf.ReadTimeout, 0)
	conf.WriteTimeout = max(conf.WriteTimeout, 0)

	dial := conf.Dialer
	conf.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &postgresConn{Conn: conn, fallback: fallback}, nil
	}
}

// postgresConnector gives logging in to PostgreSQL no longer than timeout,
// however long the caller has. A proxy that accepts connections for a database
// it cannot reach would otherwise use up the caller's whole budget, ten minutes
// for a migration, before the caller had asked the database for anything.
type postgresConnector struct {
	*pgdriver.Connector
	timeout time.Duration
}

func (c postgresConnector) Connect(ctx context.Context) (driver.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.Connector.Connect(ctx)
}

// postgresConn is a connection to PostgreSQL that is never without a deadline:
// clearing one sets it to fallback from now. See boundPostgresIO.
type postgresConn struct {
	net.Conn
	fallback time.Duration
}

func (c *postgresConn) orFallback(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().Add(c.fallback)
	}
	return t
}

func (c *postgresConn) SetDeadline(t time.Time) error {
	return c.Conn.SetDeadline(c.orFallback(t))
}

func (c *postgresConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(c.orFallback(t))
}

func (c *postgresConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(c.orFallback(t))
}

// waitPostgresAdvisoryLock takes the session-level advisory lock key on conn,
// waiting until ctx expires or is cancelled.
//
// pgdriver reads a context's deadline but never notices its cancellation, so
// without help a server told to stop while it queues behind another replica
// would go on waiting for the rest of its budget, ten minutes for a migration.
// Closing the connection ends the wait at once. PostgreSQL drops the abandoned
// request, or releases the lock, when it finds the session gone.
func waitPostgresAdvisoryLock(ctx context.Context, conn bun.Conn, key int64) error {
	var netConn net.Conn
	if err := conn.Raw(func(dc any) error {
		c, ok := dc.(interface{ Conn() net.Conn })
		if !ok {
			return fmt.Errorf("unexpected PostgreSQL connection type %T", dc)
		}
		netConn = c.Conn()
		return nil
	}); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = netConn.Close() })

	_, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock(?)", key)
	if !stop() {
		// ctx ended, possibly just as the lock was granted. The connection is
		// closed or about to be, so it must not go back to the pool.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		return ctx.Err()
	}
	deadline, ok := ctx.Deadline()
	switch {
	case err != nil && ok && !time.Now().Before(deadline):
		// The connection's deadline is ctx's own, and can fire a moment before it.
		return context.DeadlineExceeded
	case !ok && errors.Is(err, os.ErrDeadlineExceeded):
		// Only "i/o timeout" otherwise, which reads like a network fault.
		return fmt.Errorf("not granted within sql_request_timeout_sec (or a timeout set in the DSN); "+
			"another vx-cadno or a migration probably holds it, or the database has stopped answering: %w", err)
	}
	return err
}
