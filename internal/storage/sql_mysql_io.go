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
	"syscall"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
)

// mysqlDeadlineGrace is how long after the caller's own deadline mysqlNetConn
// ends an exchange. The driver closes the connection at the deadline itself and
// reports the context's error, so this only has to act where the driver has
// stopped watching the context, and must not get there first.
const mysqlDeadlineGrace = time.Second

// newMySQLConnector returns a connector whose connections never wait for ever
// for a server that has stopped answering.
//
// go-sql-driver/mysql ends a call when its context does, but not everything it
// does has a context. COMMIT and ROLLBACK are sent with none, closing a result
// stops watching the context and then reads whatever is left of it, and bun
// asks for the server's version with context.Background when the backend is
// opened. The driver sets no timeout of its own, so each of those waited until
// the operating system gave the connection up, if it ever did (#904).
//
// So every read and write is given a deadline: the later of the caller's own
// and fallback from now. No statement or result is cut short of what its caller
// allowed, a migration's included, and nothing is without a limit. Logging in is
// the one thing held to fallback even if the caller allows longer: see
// mysqlConnector. A readTimeout or writeTimeout in the DSN is the operator's
// choice and is left to the driver.
func newMySQLConnector(cfg *mysqldriver.Config, fallback time.Duration) (driver.Connector, error) {
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		netConn := &mysqlNetConn{
			Conn:        conn,
			fallback:    fallback,
			limitReads:  cfg.ReadTimeout == 0,
			limitWrites: cfg.WriteTimeout == 0,
		}
		if dialled, ok := ctx.Value(mysqlDialledKey{}).(**mysqlNetConn); ok {
			*dialled = netConn
		}
		return netConn, nil
	}
	connector, err := mysqldriver.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	return mysqlConnector{Connector: connector, timeout: fallback}, nil
}

// mysqlDialledKey is the context key under which mysqlConnector.Connect passes
// DialFunc the place to leave the connection it made. The driver has no
// accessor for it.
type mysqlDialledKey struct{}

// mysqlConnector gives logging in no longer than timeout, however long the
// caller has. A proxy that accepts connections for a database it cannot reach
// would otherwise use up the caller's whole budget, ten minutes for a migration.
type mysqlConnector struct {
	driver.Connector
	timeout time.Duration
}

func (c mysqlConnector) Connect(ctx context.Context) (driver.Conn, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, c.timeout, errSQLRequestTimeout)
	defer cancel()
	var netConn *mysqlNetConn
	conn, err := c.Connector.Connect(context.WithValue(ctx, mysqlDialledKey{}, &netConn))
	if err != nil {
		// Set here, or by callCtx for the operation that needed the connection.
		if errors.Is(context.Cause(ctx), errSQLRequestTimeout) {
			err = fmt.Errorf("logging in did not finish within %s (sql_request_timeout_sec): %w", c.timeout, err)
		}
		return nil, err
	}
	full, ok := conn.(mysqlDriverConn)
	if !ok || netConn == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected MySQL connection type %T", conn)
	}
	return &mysqlConn{mysqlDriverConn: full, netConn: netConn}, nil
}

// mysqlDriverConn is everything the driver's connection offers database/sql,
// which looks for each of these separately and does without the ones it does
// not find. Listing them is what makes mysqlConn pass them on.
type mysqlDriverConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
	driver.SessionResetter
	driver.Validator
	driver.NamedValueChecker
}

// mysqlConn tells its network connection how long each call's caller allows.
type mysqlConn struct {
	mysqlDriverConn
	netConn *mysqlNetConn
}

func (c *mysqlConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.netConn.allow(ctx)
	return c.mysqlDriverConn.ExecContext(ctx, query, args)
}

// QueryContext's allowance outlives the call, for reading the rows it returns.
func (c *mysqlConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.netConn.allow(ctx)
	return c.mysqlDriverConn.QueryContext(ctx, query, args)
}

// PrepareContext's allowance also covers running the statement, which does not
// come back through this type.
func (c *mysqlConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	c.netConn.allow(ctx)
	return c.mysqlDriverConn.PrepareContext(ctx, query)
}

func (c *mysqlConn) Ping(ctx context.Context) error {
	c.netConn.allow(ctx)
	return c.mysqlDriverConn.Ping(ctx)
}

// Close sends the server a goodbye, which is not worth the time the
// connection's last call was allowed.
func (c *mysqlConn) Close() error {
	c.netConn.allow(context.Background())
	return c.mysqlDriverConn.Close()
}

func (c *mysqlConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.netConn.allow(ctx)
	tx, err := c.mysqlDriverConn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &mysqlTx{Tx: tx, conn: c, readOnly: opts.ReadOnly}, nil
}

// mysqlTx ends a transaction within the fallback, whatever its last statement
// was allowed.
type mysqlTx struct {
	driver.Tx
	conn     *mysqlConn
	readOnly bool
}

// Commit says so when the outcome is unknown. Once COMMIT has been sent, losing
// the connection does not mean that the transaction was not saved, and the
// driver's own "invalid connection" reads as though it does. It also reads as a
// network fault when it was the fallback that ran out, so that is named too.
func (t *mysqlTx) Commit() error {
	usable := t.conn.IsValid()
	t.conn.netConn.allow(context.Background())
	err := t.conn.netConn.nameLimit(t.Tx.Commit())
	if err == nil || t.readOnly || !usable || errors.Is(err, driver.ErrBadConn) || refusedByMySQL(err) {
		// Saved; nothing to save; never sent; or answered, with a refusal.
		return err
	}
	return fmt.Errorf("the database did not confirm the commit, so the change may or may not have been saved: %w", err)
}

// refusedByMySQL reports whether err is the server's answer that a commit was
// not saved. Three kinds of answer do not say that: a proxy's, when it lost the
// server; one that the session or the statement was ended; and one that the
// server failed to write a file, which can be the binary log's next one, started
// once the commit has been saved.
func refusedByMySQL(err error) bool {
	var answer *mysqldriver.MySQLError
	if !errors.As(err, &answer) {
		return false
	}
	switch answer.Number {
	case 1016, // ER_CANT_OPEN_FILE
		1026, // ER_ERROR_ON_WRITE
		1053, // ER_SERVER_SHUTDOWN
		1098, // ER_NO_UNIQUE_LOGFILE
		1180, // ER_ERROR_DURING_COMMIT
		1317, // ER_QUERY_INTERRUPTED, and ProxySQL's for a statement it killed
		1598, // ER_BINLOG_LOGGING_IMPOSSIBLE, as MySQL shuts itself down
		1907, // ProxySQL's for a statement it killed at its own time limit
		1927, // MariaDB's ER_CONNECTION_KILLED, and MaxScale's for a session it ended
		1969: // MariaDB's ER_STATEMENT_TIMEOUT
		return false
	}
	// Below 1000 are the server's errors from the operating system, for files.
	// From 2000 to 2999 are those a client library finds by itself, such as 2006
	// and 2013 for a lost server: no server sends them, but ProxySQL is a client
	// of the server, and passes its own on.
	return answer.Number >= 1000 && (answer.Number < 2000 || answer.Number > 2999)
}

func (t *mysqlTx) Rollback() error {
	t.conn.netConn.allow(context.Background())
	return t.conn.netConn.nameLimit(t.Tx.Rollback())
}

// mysqlNetConn is a connection to MySQL on which no read or write is without a
// deadline. See newMySQLConnector.
//
// until and timedOut are not locked: database/sql lets one goroutine at a time
// use a connection.
type mysqlNetConn struct {
	net.Conn
	fallback    time.Duration
	limitReads  bool
	limitWrites bool
	until       time.Time
	// timedOut is whether a deadline set here has ended a read or write since
	// the last call to allow. The driver logs that error and returns another.
	// One of the DSN's timeouts does not count.
	timedOut bool
}

// allow lets reads and writes last until ctx's deadline from now on, if that is
// later than the fallback. A ctx without one leaves them the fallback.
func (c *mysqlNetConn) allow(ctx context.Context) {
	c.timedOut = false
	c.until = time.Time{}
	if deadline, ok := ctx.Deadline(); ok {
		c.until = deadline.Add(mysqlDeadlineGrace)
	}
}

// nameLimit names the setting to raise in err, if the fallback is what ended the
// call. It is for calls that were allowed nothing longer.
func (c *mysqlNetConn) nameLimit(err error) error {
	if err == nil || !c.timedOut {
		return err
	}
	return fmt.Errorf("no answer within %s (sql_request_timeout_sec): %w", c.fallback, err)
}

func (c *mysqlNetConn) deadline() time.Time {
	if t := time.Now().Add(c.fallback); t.After(c.until) {
		return t
	}
	return c.until
}

// Read clears the deadline afterwards. Before reusing an idle connection the
// driver checks that it is still open, and one whose deadline had passed while
// it was idle would be thrown away as broken.
func (c *mysqlNetConn) Read(p []byte) (int, error) {
	if !c.limitReads {
		return c.Conn.Read(p)
	}
	if err := c.SetReadDeadline(c.deadline()); err != nil {
		return 0, err
	}
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	n, err := c.Conn.Read(p)
	c.timedOut = c.timedOut || errors.Is(err, os.ErrDeadlineExceeded)
	return n, err
}

func (c *mysqlNetConn) Write(p []byte) (int, error) {
	if !c.limitWrites {
		return c.Conn.Write(p)
	}
	if err := c.SetWriteDeadline(c.deadline()); err != nil {
		return 0, err
	}
	defer func() { _ = c.SetWriteDeadline(time.Time{}) }()
	n, err := c.Conn.Write(p)
	c.timedOut = c.timedOut || errors.Is(err, os.ErrDeadlineExceeded)
	return n, err
}

// SyscallConn is what the driver's check of an idle connection uses. Without it
// the check passes every connection, broken ones included.
func (c *mysqlNetConn) SyscallConn() (syscall.RawConn, error) {
	conn, ok := c.Conn.(syscall.Conn)
	if !ok {
		return nil, fmt.Errorf("%T has no underlying descriptor", c.Conn)
	}
	return conn.SyscallConn()
}
