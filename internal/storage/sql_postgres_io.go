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
	"strings"
	"sync/atomic"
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
// and postgresConn puts fallback in its place, and says so if that is what ends
// the call.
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

// postgresDeadlineSlack is how close to a context's deadline a login has to end
// for that deadline to be what ended it. The connection has the same deadline,
// and can notice it a moment before the context does.
const postgresDeadlineSlack = 10 * time.Millisecond

// Connect names the setting to raise if timeout is what ended the login. The
// driver reports only "i/o timeout", whichever limit it was.
func (c postgresConnector) Connect(ctx context.Context) (driver.Conn, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, c.timeout, errSQLRequestTimeout)
	defer cancel()
	conn, err := c.Connector.Connect(ctx)
	if err == nil {
		full, ok := conn.(*pgdriver.Conn)
		if !ok {
			_ = conn.Close()
			return nil, fmt.Errorf("unexpected PostgreSQL connection type %T", conn)
		}
		return &postgresSession{full}, nil
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < postgresDeadlineSlack {
		<-ctx.Done() // or there is no cause to read yet
	}
	// Set here, or by callCtx for the operation that needed the connection.
	if errors.Is(context.Cause(ctx), errSQLRequestTimeout) {
		err = fmt.Errorf("logging in did not finish within %s (sql_request_timeout_sec): %w", c.timeout, err)
	}
	return nil, err
}

// pgdriverConn is a name to embed pgdriver.Conn under. Its own would hide the
// Conn method that waitPostgresAdvisoryLock needs.
type pgdriverConn = pgdriver.Conn

// postgresSession is the driver's connection with its transactions wrapped.
type postgresSession struct{ *pgdriverConn }

func (s *postgresSession) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := s.pgdriverConn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &postgresTx{Tx: tx, readOnly: opts.ReadOnly}, nil
}

type postgresTx struct {
	driver.Tx
	readOnly bool
}

// Commit says so when the outcome is unknown. Once COMMIT has been sent, losing
// the connection does not mean that the transaction was not saved.
func (t *postgresTx) Commit() error {
	err := t.Tx.Commit()
	if err == nil || t.readOnly || errors.Is(err, driver.ErrBadConn) || refusedByPostgres(err) {
		// Saved; nothing to save; never sent; or answered, with a refusal.
		return err
	}
	return fmt.Errorf("the database did not confirm the commit, so the change may or may not have been saved: %w", err)
}

// refusedByPostgres reports whether err is the server's answer that it did not do
// what it was asked. An answer that ends the session is not one: PostgreSQL can
// give it after saving a commit, and has a PANIC for just that. Nor is one that
// says the outcome is unknown, or that something between here and the server lost
// it: SQLSTATE 40003 and class 08.
func refusedByPostgres(err error) bool {
	var answer pgdriver.Error
	if !errors.As(err, &answer) {
		return false
	}
	severity, code := answer.Field('V'), answer.Field('C')
	return severity != "FATAL" && severity != "PANIC" && code != "40003" && !strings.HasPrefix(code, "08")
}

// postgresConn is a connection to PostgreSQL that is never without a deadline:
// clearing one sets it to fallback from now. See boundPostgresIO.
type postgresConn struct {
	net.Conn
	fallback time.Duration
	// readFallback and writeFallback are whether fallback is the limit now.
	// Atomic because waitPostgresAdvisoryLock can close the connection while a
	// statement is using it, and closing a TLS connection sets a deadline.
	readFallback  atomic.Bool
	writeFallback atomic.Bool
}

func (c *postgresConn) orFallback(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().Add(c.fallback)
	}
	return t
}

func (c *postgresConn) SetDeadline(t time.Time) error {
	c.readFallback.Store(t.IsZero())
	c.writeFallback.Store(t.IsZero())
	return c.Conn.SetDeadline(c.orFallback(t))
}

func (c *postgresConn) SetReadDeadline(t time.Time) error {
	c.readFallback.Store(t.IsZero())
	return c.Conn.SetReadDeadline(c.orFallback(t))
}

func (c *postgresConn) SetWriteDeadline(t time.Time) error {
	c.writeFallback.Store(t.IsZero())
	return c.Conn.SetWriteDeadline(c.orFallback(t))
}

func (c *postgresConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, c.nameLimit(err, &c.readFallback)
}

func (c *postgresConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, c.nameLimit(err, &c.writeFallback)
}

// nameLimit names the setting to raise in err, if fallback is what ended the
// read or write. A caller's deadline and a timeout in the DSN are not fallback.
func (c *postgresConn) nameLimit(err error, limited *atomic.Bool) error {
	if !errors.Is(err, os.ErrDeadlineExceeded) || !limited.Load() {
		return err
	}
	return fmt.Errorf("no answer within %s (%w): %w", c.fallback, errSQLRequestTimeout, err)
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
		// Without this it reads like a network fault.
		limit := ""
		if !errors.Is(err, errSQLRequestTimeout) {
			limit = " (a timeout set in the DSN ran out)"
		}
		return fmt.Errorf("not granted in time%s; another vx-cadno or a migration probably holds it, "+
			"or the database has stopped answering: %w", limit, err)
	}
	return err
}
