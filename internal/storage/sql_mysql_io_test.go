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
	"bufio"
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/uptrace/bun"
)

// fakeMySQL speaks just enough of MySQL's protocol to log a client in and
// answer its statements, and stops answering where a spec asks it to. A silent
// server keeps the connection open and says nothing more on it.
type fakeMySQL struct {
	// mute accepts connections and never says anything.
	mute bool
	// drip sends a greeting that never ends, a byte at a time, each sooner than
	// any limit on a single read.
	drip bool
	// silentAt stops the server at the first statement containing it, and
	// silentAtPing at the first ping.
	silentAt     string
	silentAtPing bool
	// silentAfterColumns stops after a SELECT's columns, before any row, and
	// silentAfterRow after its one row, before the marker that ends the result.
	silentAfterColumns bool
	silentAfterRow     bool
	// stopReading leaves everything after the login unread.
	stopReading bool
	// refuse answers a statement containing it with an error, whose number is
	// refuseWith, or 1105 (ER_UNKNOWN_ERROR) without one.
	refuse     string
	refuseWith uint16
	// hangUpAt closes the connection in place of answering a statement containing
	// it, and hangUpAfter once it has answered one.
	hangUpAt    string
	hangUpAfter string
	// delay comes before the answer to each statement and ping, and before the
	// marker that ends a result.
	delay time.Duration
	// lockHeldFor is how many times GET_LOCK reports the lock as still held.
	lockHeldFor atomic.Int32
	// connections counts the ones accepted, and hungUp the ones since closed.
	connections atomic.Int32
	hungUp      atomic.Int32
}

// start listens on a local port, and returns the DSN to reach it and a function
// that closes every connection.
func (f *fakeMySQL) start() (dsn string, stop func()) {
	GinkgoHelper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	Expect(err).NotTo(HaveOccurred())
	done := make(chan struct{})
	stop = sync.OnceFunc(func() {
		close(done)
		_ = ln.Close()
	})
	DeferCleanup(stop)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.connections.Add(1)
			go func() {
				defer f.hungUp.Add(1)
				defer func() { _ = conn.Close() }()
				if f.serve(conn) {
					<-done
				}
			}()
		}
	}()
	// maxAllowedPacket saves the fake from being asked for it.
	return "u:p@tcp(" + ln.Addr().String() + ")/ca?maxAllowedPacket=67108864", stop
}

// serve reports whether the connection is to be left open, silent, when it
// returns. The alternative is hanging up.
func (f *fakeMySQL) serve(conn net.Conn) bool {
	if f.mute {
		return true
	}
	const (
		ok  = "\x00\x00\x00\x02\x00\x00\x00"
		eof = "\xfe\x00\x00\x02\x00"
	)
	if f.drip {
		_, err := conn.Write([]byte{0xff, 0xff, 0x00, 0x00})
		for err == nil {
			time.Sleep(20 * time.Millisecond)
			_, err = conn.Write([]byte{0x0a})
		}
		return false
	}
	in := bufio.NewReader(conn)
	var seq byte
	send := func(payload string) {
		n := len(payload)
		_, _ = conn.Write(append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload...))
		seq++
	}
	read := func() (string, bool) {
		var head [4]byte
		if _, err := io.ReadFull(in, head[:]); err != nil {
			return "", false
		}
		seq = head[3] + 1
		body := make([]byte, int(head[0])|int(head[1])<<8|int(head[2])<<16)
		_, err := io.ReadFull(in, body)
		return string(body), err == nil
	}

	// Protocol 10, with the capabilities for protocol 4.1, transactions and
	// authentication plugins, and 20 bytes of scramble in two parts.
	send("\x0a8.4.0\x00\x01\x00\x00\x00abcdefgh\x00\x01\xa2\x21\x02\x00\x08\x00\x15" +
		strings.Repeat("\x00", 10) + "ijklmnopqrst\x00mysql_native_password\x00")
	if _, more := read(); !more {
		return false
	}
	send(ok)
	if f.stopReading {
		return true
	}

	var prepared string
	for {
		msg, more := read()
		if !more || msg == "" {
			return false
		}
		command, query := msg[0], msg[1:]
		switch command {
		case 0x16: // COM_STMT_PREPARE, answered as statement 1, with no parameters
			prepared = query
			send("\x00\x01\x00\x00\x00" + strings.Repeat("\x00", 7))
			continue
		case 0x17: // COM_STMT_EXECUTE
			query = prepared
		case 0x19: // COM_STMT_CLOSE, which has no answer
			continue
		}
		if command == 0x0e { // COM_PING
			if f.silentAtPing {
				return true
			}
			time.Sleep(f.delay)
			send(ok)
			continue
		}
		if f.silentAt != "" && strings.Contains(query, f.silentAt) {
			return true
		}
		if f.hangUpAt != "" && strings.Contains(query, f.hangUpAt) {
			return false
		}
		value := "8.4.0" // for bun, which asks for the version
		if !strings.Contains(query, "version()") {
			time.Sleep(f.delay)
			value = "1"
		}
		if strings.Contains(query, "GET_LOCK") && f.lockHeldFor.Add(-1) >= 0 {
			value = "0"
		}
		switch {
		case f.refuse != "" && strings.Contains(query, f.refuse):
			number := cmp.Or(f.refuseWith, 1105)
			send("\xff" + string([]byte{byte(number), byte(number >> 8)}) + "#HY000refused")
		case !strings.HasPrefix(query, "SELECT"):
			send(ok)
		case strings.Contains(query, "version()"), strings.Contains(query, "LOCK"):
			f.sendRow(send, value)
			send(eof)
		case strings.Contains(query, "bun_migrations"): // none applied yet
			f.sendColumns(send)
			send(eof)
		default:
			if f.silentAfterColumns {
				f.sendColumns(send)
				return true
			}
			f.sendRow(send, value)
			if f.silentAfterRow {
				return true
			}
			time.Sleep(f.delay)
			send(eof)
		}
		if f.hangUpAfter != "" && strings.Contains(query, f.hangUpAfter) {
			return false
		}
	}
}

// sendColumns announces a result with one text column called "n".
func (f *fakeMySQL) sendColumns(send func(string)) {
	send("\x01")
	send("\x03def\x00\x00\x00\x01n\x00\x0c\x21\x00\x10\x00\x00\x00\xfd\x00\x00\x00\x00\x00")
	send("\xfe\x00\x00\x02\x00")
}

func (f *fakeMySQL) sendRow(send func(string), value string) {
	f.sendColumns(send)
	send(string([]byte{byte(len(value))}) + value)
}

var _ = Describe("MySQL I/O limits", func() {
	const (
		// requestTimeout is the backend's, and so the limit on a call that has
		// no deadline of its own.
		requestTimeout = 300 * time.Millisecond
		// prompt is how long any of these may take on a loaded machine.
		prompt = 5 * time.Second
		// roomy is a caller's deadline that is not meant to be what ends a call.
		roomy = time.Minute
	)
	bg := context.Background()
	ourLimit := ContainSubstring("no answer within 300ms (sql_request_timeout_sec)")
	loginLimit := ContainSubstring("logging in did not finish within 300ms (sql_request_timeout_sec)")
	// tooLong is more than the socket buffers hold, so writing it blocks if the
	// server does not read it.
	tooLong := "SELECT '" + strings.Repeat("x", 32<<20) + "'"

	// expectPrompt runs fn and fails, rather than hangs, if it does not return.
	expectPrompt := func(fn func() error) error {
		GinkgoHelper()
		result := make(chan error, 1)
		go func() {
			defer GinkgoRecover()
			result <- fn()
		}()
		var err error
		Eventually(result).WithTimeout(prompt).Should(Receive(&err), "the call is still waiting on a silent server")
		return err
	}

	// open starts server and opens a backend on it, adding params to the DSN.
	open := func(server *fakeMySQL, params string) *SQLBackend {
		GinkgoHelper()
		dsn, stop := server.start()
		dsn += params
		var b *SQLBackend
		Expect(expectPrompt(func() (err error) {
			b, err = NewSQLBackend(SQLConfig{Dialect: SQLMySQL, DSN: dsn, RequestTimeout: requestTimeout})
			return err
		})).To(Succeed())
		DeferCleanup(func() {
			// First, or a call that has hung would hang the Close as well, and
			// the suite with it.
			stop()
			_ = b.Close()
		})
		return b
	}

	exec := func(b *SQLBackend, timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(bg, timeout)
		defer cancel()
		_, err := b.db.ExecContext(ctx, "UPDATE t")
		return err
	}
	selectOne := func(b *SQLBackend, ctx context.Context) error {
		var n string
		return b.db.QueryRowContext(ctx, "SELECT n").Scan(&n)
	}
	execPrepared := func(b *SQLBackend, ctx context.Context) error {
		stmt, err := b.db.DB.PrepareContext(ctx, "UPDATE t")
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()
		_, err = stmt.ExecContext(ctx)
		return err
	}
	commit := func(b *SQLBackend) error {
		return b.db.RunInTx(bg, nil, func(context.Context, bun.Tx) error { return nil })
	}

	// replaceNetConn puts to underneath conn, in place of its connection to the
	// server, and then calls then.
	replaceNetConn := func(conn bun.Conn, to net.Conn, then func(*mysqlConn) error) error {
		GinkgoHelper()
		var limited bool
		err := conn.Raw(func(driverConn any) error {
			var c *mysqlConn
			if c, limited = driverConn.(*mysqlConn); !limited {
				return nil
			}
			_ = c.netConn.Conn.Close()
			c.netConn.Conn = to
			return then(c)
		})
		// Not in there, where failing with a transaction open would deadlock.
		Expect(limited).To(BeTrue(), "the backend's connections have no limits")
		return err
	}

	Describe("a server that stops answering", func() {
		// bun asks for the version while the backend is being opened, with no
		// context, so open is itself the assertion here.
		DescribeTable("does not hang opening the backend",
			func(server *fakeMySQL) { open(server, "") },
			Entry("before the login", &fakeMySQL{mute: true}),
			Entry("during the login", &fakeMySQL{drip: true}),
			Entry("at the version query", &fakeMySQL{silentAt: "version()"}),
		)

		DescribeTable("does not hang a call that has no deadline",
			func(server *fakeMySQL, call func(b *SQLBackend) error) {
				b := open(server, "")
				Expect(expectPrompt(func() error { return call(b) })).To(MatchError(mysqldriver.ErrInvalidConn))
				Expect(b.db.Stats().OpenConnections).To(BeZero(), "the abandoned connection was kept")
			},
			Entry("a ping", &fakeMySQL{silentAtPing: true},
				func(b *SQLBackend) error { return b.db.PingContext(bg) }),
			Entry("beginning a transaction", &fakeMySQL{silentAt: "START TRANSACTION"},
				func(b *SQLBackend) error { _, err := b.db.BeginTx(bg, nil); return err }),
			Entry("a statement", &fakeMySQL{silentAt: "UPDATE"},
				func(b *SQLBackend) error { _, err := b.db.ExecContext(bg, "UPDATE t"); return err }),
			Entry("a prepared statement", &fakeMySQL{silentAt: "UPDATE"},
				func(b *SQLBackend) error { return execPrepared(b, bg) }),
			Entry("reading rows", &fakeMySQL{silentAfterColumns: true},
				func(b *SQLBackend) error { return selectOne(b, bg) }),
			Entry("finishing a result", &fakeMySQL{silentAfterRow: true},
				func(b *SQLBackend) error { return selectOne(b, bg) }),
			Entry("committing", &fakeMySQL{silentAt: "COMMIT"}, commit),
			Entry("rolling back", &fakeMySQL{silentAt: "ROLLBACK"}, func(b *SQLBackend) error {
				tx, err := b.db.BeginTx(bg, nil)
				if err != nil {
					return err
				}
				return tx.Rollback()
			}),
		)

		// The driver drops the deadline for each of these, so having one did not
		// help. They get the request timeout, not the statement's minute.
		DescribeTable("does not hang ending a transaction that has a longer deadline",
			func(server *fakeMySQL, end func(bun.Tx) error) {
				b := open(server, "")
				ctx, cancel := context.WithTimeout(bg, roomy)
				defer cancel()
				tx, err := b.db.BeginTx(ctx, nil)
				Expect(err).NotTo(HaveOccurred())
				_, err = tx.ExecContext(ctx, "UPDATE t")
				Expect(err).NotTo(HaveOccurred())
				Expect(expectPrompt(func() error { return end(tx) })).To(MatchError(mysqldriver.ErrInvalidConn))
			},
			Entry("by committing", &fakeMySQL{silentAt: "COMMIT"}, bun.Tx.Commit),
			Entry("by rolling back", &fakeMySQL{silentAt: "ROLLBACK"}, bun.Tx.Rollback),
		)

		// What the statement was allowed must not carry over.
		DescribeTable("does not hang a call that has no deadline after one that has a longer one",
			func(server *fakeMySQL, call func(bun.Conn) error) {
				conn, err := open(server, "").db.Conn(bg)
				Expect(err).NotTo(HaveOccurred())
				defer func() { _ = conn.Close() }()
				ctx, cancel := context.WithTimeout(bg, roomy)
				defer cancel()
				_, err = conn.ExecContext(ctx, "UPDATE t")
				Expect(err).NotTo(HaveOccurred())
				Expect(expectPrompt(func() error { return call(conn) })).To(MatchError(mysqldriver.ErrInvalidConn))
			},
			Entry("a ping", &fakeMySQL{silentAtPing: true},
				func(conn bun.Conn) error { return conn.PingContext(bg) }),
			Entry("beginning a transaction", &fakeMySQL{silentAt: "START TRANSACTION"},
				func(conn bun.Conn) error { _, err := conn.BeginTx(bg, nil); return err }),
		)

		It("does not hang closing a connection whose last call has a longer deadline", func() {
			conn, err := open(&fakeMySQL{}, "").db.Conn(bg)
			Expect(err).NotTo(HaveOccurred())
			defer func() { _ = conn.Close() }()
			ctx, cancel := context.WithTimeout(bg, roomy)
			defer cancel()
			_, err = conn.ExecContext(ctx, "UPDATE t")
			Expect(err).NotTo(HaveOccurred())
			// Nobody reads the other end, so saying goodbye blocks.
			unread, other := net.Pipe()
			defer func() { _ = other.Close() }()
			Expect(expectPrompt(func() error {
				return replaceNetConn(conn, unread, (*mysqlConn).Close)
			})).To(HaveOccurred())
		})

		It("does not hang finishing a result once the deadline has passed", func() {
			b := open(&fakeMySQL{silentAfterRow: true}, "")
			ctx, cancel := context.WithTimeout(bg, 2*requestTimeout)
			defer cancel()
			Expect(expectPrompt(func() error { return selectOne(b, ctx) })).To(HaveOccurred())
		})

		It("does not spend a caller's longer deadline on logging in", func() {
			b := open(&fakeMySQL{drip: true}, "")
			ctx, cancel := context.WithTimeout(bg, roomy)
			defer cancel()
			Expect(expectPrompt(func() error { return b.db.PingContext(ctx) })).To(MatchError(loginLimit))
		})

		It("names the request timeout when that is what ended an operation's own login", func() {
			b := open(&fakeMySQL{drip: true}, "")
			Expect(expectPrompt(func() error { return b.EnsureReady(bg) })).
				To(MatchError(And(ContainSubstring("not reachable"), loginLimit)))
			_, err := b.Get(bg, KeyCRL)
			Expect(err).To(MatchError(loginLimit))
		})

		It("does not blame the request timeout for a login that ran out of the caller's time", func() {
			b := open(&fakeMySQL{drip: true}, "")
			ctx, cancel := context.WithTimeout(bg, requestTimeout/3)
			defer cancel()
			Expect(expectPrompt(func() error { return b.db.PingContext(ctx) })).
				To(And(MatchError(context.DeadlineExceeded), Not(MatchError(loginLimit))))
		})

		It("names the request timeout when that is what ended a rollback", func() {
			b := open(&fakeMySQL{silentAt: "ROLLBACK"}, "")
			tx, err := b.db.BeginTx(bg, nil)
			Expect(err).NotTo(HaveOccurred())
			Expect(expectPrompt(tx.Rollback)).To(MatchError(ourLimit))
		})

		It("does not hang a write", func() {
			b := open(&fakeMySQL{stopReading: true}, "")
			Expect(expectPrompt(func() error {
				_, err := b.db.ExecContext(bg, tooLong)
				return err
			})).To(HaveOccurred())
		})
	})

	Describe("a call that has a deadline", func() {
		// The server takes longer than the fallback, so the deadline is what the
		// call has to be living by.
		const slow = 2 * requestTimeout

		It("is held to that deadline and nothing shorter", func() {
			b := open(&fakeMySQL{delay: slow}, "")
			Expect(exec(b, roomy)).To(Succeed())
			ctx, cancel := context.WithTimeout(bg, roomy)
			defer cancel()
			Expect(selectOne(b, ctx)).To(Succeed(), "reading a result")
			Expect(b.db.PingContext(ctx)).To(Succeed(), "a ping")
			tx, err := b.db.BeginTx(ctx, nil)
			Expect(err).NotTo(HaveOccurred(), "beginning a transaction")
			// Ending it has the request timeout, which this server exceeds.
			_ = tx.Rollback()
		})

		It("is held to that deadline when it runs a statement prepared with it", func() {
			ctx, cancel := context.WithTimeout(bg, roomy)
			defer cancel()
			Expect(execPrepared(open(&fakeMySQL{delay: slow}, ""), ctx)).To(Succeed())
		})

		It("reports the deadline when that is what ends it", func() {
			b := open(&fakeMySQL{silentAt: "UPDATE"}, "")
			Expect(expectPrompt(func() error { return exec(b, 2*requestTimeout) })).
				To(MatchError(context.DeadlineExceeded))
		})

		It("is still held to a shorter readTimeout given in the DSN", func() {
			b := open(&fakeMySQL{delay: slow}, "&readTimeout=100ms")
			Expect(exec(b, roomy)).To(MatchError(mysqldriver.ErrInvalidConn))
		})

		It("is still held to a shorter writeTimeout given in the DSN", func() {
			b := open(&fakeMySQL{stopReading: true}, "&writeTimeout=100ms")
			ctx, cancel := context.WithTimeout(bg, roomy)
			defer cancel()
			Expect(expectPrompt(func() error {
				_, err := b.db.ExecContext(ctx, tooLong)
				return err
			})).To(MatchError(os.ErrDeadlineExceeded))
		})
	})

	It("leaves a commit the longer readTimeout given in the DSN", func() {
		b := open(&fakeMySQL{delay: 2 * requestTimeout}, "&readTimeout=30s")
		tx, err := b.db.BeginTx(bg, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(tx.Commit()).To(Succeed())
	})

	Describe("reporting a failed migration", func() {
		migrationLimit := ContainSubstring("raise sql_migration_timeout_sec")
		ensureReady := func(server *fakeMySQL, timeout time.Duration) error {
			b := open(server, "")
			b.migrationTimeout = timeout
			return expectPrompt(func() error { return b.EnsureReady(bg) })
		}

		It("does not suggest the migration timeout when that is not what ran out", func() {
			Expect(ensureReady(&fakeMySQL{refuse: "CREATE TABLE IF NOT EXISTS `puppet_ca"}, roomy)).
				To(MatchError(And(ContainSubstring("running migrations: "), Not(migrationLimit))))
		})

		It("suggests it when that is what ran out", func() {
			Expect(ensureReady(&fakeMySQL{silentAt: "CREATE TABLE IF NOT EXISTS `puppet_ca"}, 2*requestTimeout)).
				To(MatchError(And(ContainSubstring("running migrations ("), migrationLimit)))
		})

		It("suggests it for a migration lock that another replica holds", func() {
			held := &fakeMySQL{}
			held.lockHeldFor.Store(1 << 30)
			Expect(ensureReady(held, 2*requestTimeout)).
				To(MatchError(And(ContainSubstring("acquiring migration lock ("), migrationLimit)))
		})

		It("does not suggest it for a migration lock the server refused", func() {
			Expect(ensureReady(&fakeMySQL{refuse: "GET_LOCK"}, roomy)).
				To(MatchError(And(ContainSubstring("acquiring migration lock: "), Not(migrationLimit))))
		})
	})

	Describe("reporting a failed commit", func() {
		unknown := ContainSubstring("may or may not have been saved")

		It("says that the outcome is unknown, and which limit ran out, when nothing came back", func() {
			b := open(&fakeMySQL{silentAt: "COMMIT"}, "")
			Expect(expectPrompt(func() error { return commit(b) })).To(MatchError(And(unknown, ourLimit)))
		})

		It("does not blame the request timeout for a readTimeout given in the DSN", func() {
			b := open(&fakeMySQL{silentAt: "COMMIT"}, "&readTimeout=100ms")
			Expect(expectPrompt(func() error { return commit(b) })).To(MatchError(And(unknown, Not(ourLimit))))
		})

		It("says that the outcome is unknown when the server hangs up instead", func() {
			b := open(&fakeMySQL{hangUpAt: "COMMIT"}, "")
			Expect(expectPrompt(func() error { return commit(b) })).To(MatchError(And(unknown, Not(ourLimit))))
		})

		It("does not claim that a read-only transaction may have saved something", func() {
			b := open(&fakeMySQL{silentAt: "COMMIT"}, "")
			Expect(expectPrompt(func() error {
				return b.db.RunInTx(bg, &sql.TxOptions{ReadOnly: true}, func(context.Context, bun.Tx) error { return nil })
			})).To(MatchError(And(ourLimit, Not(unknown))))
		})

		// What the server answered has to stay in the error either way: a
		// deadlock is recognised by its number, and tried again.
		answered := func(number uint16) error {
			err := commit(open(&fakeMySQL{refuse: "COMMIT", refuseWith: number}, ""))
			var answer *mysqldriver.MySQLError
			Expect(errors.As(err, &answer)).To(BeTrue(), "got %v", err)
			Expect(answer.Number).To(Equal(number))
			return err
		}

		DescribeTable("reports a refusal as one",
			func(number uint16) { Expect(answered(number)).NotTo(MatchError(unknown)) },
			Entry("the first number after the operating system's", uint16(1000)),
			Entry("an error with no number of its own", uint16(1105)),
			Entry("a lock wait timeout", uint16(1205)),
			Entry("a deadlock", uint16(1213)),
			Entry("a server that is read-only", uint16(1290)),
			Entry("the last number before the client library's", uint16(1999)),
			Entry("the first number after them", uint16(3000)),
			Entry("a replication group that rolled it back", uint16(3101)),
		)

		DescribeTable("says that the outcome is unknown when the answer does not settle it",
			func(number uint16) { Expect(answered(number)).To(MatchError(unknown)) },
			Entry("the server could not use a file", uint16(29)),
			Entry("the last of the operating system's numbers", uint16(999)),
			Entry("the server could not open a file", uint16(1016)),
			Entry("the server could not write a file", uint16(1026)),
			Entry("the server is shutting down", uint16(1053)),
			Entry("the server could not name the next binary log", uint16(1098)),
			Entry("an error during the commit", uint16(1180)),
			Entry("the statement was interrupted", uint16(1317)),
			Entry("MySQL is stopping because it cannot write the binary log", uint16(1598)),
			Entry("ProxySQL ended it at its own time limit", uint16(1907)),
			Entry("the session was killed, by MariaDB or MaxScale", uint16(1927)),
			Entry("the statement ran out of time, on MariaDB", uint16(1969)),
			Entry("the first of the client library's numbers", uint16(2000)),
			Entry("the server had gone away", uint16(2006)),
			Entry("the server was lost during the statement", uint16(2013)),
			Entry("the last of the client library's numbers", uint16(2999)),
		)

		It("does not claim it for a commit that could not be sent", func() {
			conn, err := open(&fakeMySQL{}, "").db.Conn(bg)
			Expect(err).NotTo(HaveOccurred())
			defer func() { _ = conn.Close() }()
			tx, err := conn.BeginTx(bg, nil)
			Expect(err).NotTo(HaveOccurred())
			defer func() { _ = tx.Rollback() }()
			closed, _ := net.Pipe()
			Expect(closed.Close()).To(Succeed())
			Expect(replaceNetConn(conn, closed, func(*mysqlConn) error { return nil })).To(Succeed())
			err = tx.Commit()
			Expect(err).To(MatchError(driver.ErrBadConn))
			Expect(err).NotTo(MatchError(unknown))
		})

		It("does not claim it for a commit on a connection already lost", func() {
			b := open(&fakeMySQL{silentAt: "UPDATE"}, "")
			tx, err := b.db.BeginTx(bg, nil)
			Expect(err).NotTo(HaveOccurred())
			Expect(expectPrompt(func() error {
				_, err := tx.ExecContext(bg, "UPDATE t")
				return err
			})).To(HaveOccurred())
			err = tx.Commit()
			Expect(err).To(HaveOccurred())
			Expect(err).NotTo(MatchError(unknown))
		})
	})

	Describe("an idle connection", func() {
		It("is used again after longer than the request timeout", func() {
			server := &fakeMySQL{}
			b := open(server, "")
			ping := func() error { return b.db.PingContext(bg) }
			Expect(ping()).To(Succeed())
			// Not a wait for anything to happen: being idle is the condition.
			time.Sleep(2 * requestTimeout)
			Expect(ping()).To(Succeed())
			Expect(server.connections.Load()).To(BeEquivalentTo(1))
		})

		It("is replaced if the server has closed it", func() {
			server := &fakeMySQL{hangUpAfter: "DELETE"}
			b := open(server, "")
			_, err := b.db.ExecContext(bg, "DELETE FROM t")
			Expect(err).NotTo(HaveOccurred())
			Eventually(server.hungUp.Load).Should(BeEquivalentTo(1))
			Expect(exec(b, roomy)).To(Succeed())
			Expect(server.connections.Load()).To(BeEquivalentTo(2))
		})
	})

	Describe("waiting for a named lock with no deadline", func() {
		lock := func(b *SQLBackend) error {
			l, err := b.AcquireLock(bg, "crl")
			if err != nil {
				return err
			}
			return l.Unlock()
		}

		It("goes on for as long as the server says the lock is held", func() {
			// Each answer takes longer than the request timeout, as GET_LOCK's
			// own one-second wait does when that timeout is one second.
			server := &fakeMySQL{delay: 2 * requestTimeout}
			b := open(server, "")
			server.lockHeldFor.Store(2)
			Expect(expectPrompt(func() error {
				_, err := b.AcquireLock(bg, "crl")
				return err
			})).To(Succeed())
			Expect(server.lockHeldFor.Load()).To(BeEquivalentTo(-1), "not asked until the lock was free")
		})

		It("ends, keeping nothing, when the server stops answering", func() {
			b := open(&fakeMySQL{silentAt: "GET_LOCK"}, "")
			Expect(expectPrompt(func() error { return lock(b) })).To(MatchError(context.DeadlineExceeded))
			Expect(b.db.Stats().OpenConnections).To(BeZero(), "the abandoned connection was kept")
			local := b.localLockFor("crl")
			Expect(local.TryLock()).To(BeTrue(), "the process-local lock was kept")
			local.Unlock()
		})

		It("does not hang releasing it", func() {
			b := open(&fakeMySQL{silentAt: "RELEASE_LOCK"}, "")
			Expect(expectPrompt(func() error { return lock(b) })).To(MatchError(context.DeadlineExceeded))
			Expect(b.db.Stats().OpenConnections).To(BeZero(), "the session, and so the lock, was kept")
		})
	})
})
