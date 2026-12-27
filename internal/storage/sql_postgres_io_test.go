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
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/driver/pgdriver"
)

// fakePostgres speaks just enough of PostgreSQL's protocol to log a client in
// and acknowledge its statements, and stops answering where a spec asks it to.
type fakePostgres struct {
	// silentAt stops the server at the first statement containing it. A silent
	// server keeps the connection open and says nothing more on it.
	silentAt string
	// silentRows answers a SELECT with its columns and no rows, then stops.
	silentRows bool
	// mute accepts connections and never says anything.
	mute bool
	// muteTLS agrees to TLS and then says nothing, so the handshake stalls.
	muteTLS bool
	// delay comes before the answer to each statement.
	delay time.Duration
	// stopReading leaves everything after the login unread.
	stopReading bool
	// refuseAt answers a statement containing it with the error refuseWith, and
	// then hangs up if that is a FATAL or a PANIC. hangUpAt closes the connection
	// instead of answering one.
	refuseAt   string
	refuseWith string
	hangUpAt   string
}

// postgresError is the body of an error as PostgreSQL sends it.
func postgresError(severity, code string) string {
	return "S" + severity + "\x00V" + severity + "\x00C" + code + "\x00Mrefused by the fake\x00\x00"
}

// pgbouncerError is the body of the error PgBouncer sends when it loses the
// server. It lacks the V field, which is the one pgdriver takes the severity from.
const pgbouncerError = "SFATAL\x00C08P01\x00Mserver conn crashed?\x00\x00"

// start listens on network ("tcp" or "unix") and returns the DSN to reach it.
func (f *fakePostgres) start(network string) string {
	GinkgoHelper()
	address := "127.0.0.1:0"
	if network == "unix" {
		// Not GinkgoT().TempDir(), whose path is too long for a socket on macOS.
		dir, err := os.MkdirTemp("", "pg")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(os.RemoveAll, dir)
		address = filepath.Join(dir, "s")
	}
	ln, err := net.Listen(network, address)
	Expect(err).NotTo(HaveOccurred())

	done := make(chan struct{})
	DeferCleanup(func() {
		close(done)
		_ = ln.Close()
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				if f.serve(conn) {
					// Silent from here, with the connection still open.
					<-done
				}
			}()
		}
	}()

	if network == "unix" {
		return "unix://ca" + address
	}
	return "postgres://u:p@" + ln.Addr().String() + "/ca?sslmode=disable"
}

// serve returns when the server falls silent or the client goes away, and reports
// whether the connection is to be left open. The alternative is hanging up.
func (f *fakePostgres) serve(conn net.Conn) bool {
	if f.mute {
		return true
	}
	in := bufio.NewReader(conn)
	send := func(kind byte, payload string) {
		msg := binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(payload)+4))
		_, _ = conn.Write(append(msg, payload...))
	}
	read := func() (string, bool) {
		var size [4]byte
		if _, err := io.ReadFull(in, size[:]); err != nil {
			return "", false
		}
		body := make([]byte, binary.BigEndian.Uint32(size[:])-4)
		_, err := io.ReadFull(in, body)
		return string(body), err == nil
	}

	// The first message has no type byte: a request for TLS, or the startup.
	if _, ok := read(); !ok {
		return false
	}
	if f.muteTLS {
		_, _ = conn.Write([]byte("S"))
		return true
	}
	send('R', "\x00\x00\x00\x00") // AuthenticationOk
	send('Z', "I")
	if f.stopReading {
		return true
	}
	for {
		if _, err := in.ReadByte(); err != nil {
			return false
		}
		query, ok := read()
		at := func(s string) bool { return s != "" && strings.Contains(query, s) }
		if !ok || at(f.hangUpAt) {
			return false
		}
		if at(f.silentAt) {
			return true
		}
		if at(f.refuseAt) {
			send('E', f.refuseWith)
			if strings.HasPrefix(f.refuseWith, "SFATAL") || strings.HasPrefix(f.refuseWith, "SPANIC") {
				return false
			}
			send('Z', "I")
			continue
		}
		time.Sleep(f.delay)
		if f.silentRows && strings.HasPrefix(query, "SELECT") {
			// One int4 column called "n", and then no DataRow.
			send('T', "\x00\x01n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00")
			return true
		}
		send('C', "OK\x00")
		send('Z', "I")
	}
}

// afterQuery is a bun query hook that runs once a statement has been answered.
type afterQuery func()

func (afterQuery) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }
func (f afterQuery) AfterQuery(context.Context, *bun.QueryEvent)                      { f() }

var _ = Describe("PostgreSQL I/O limits", func() {
	const (
		// requestTimeout is the backend's, and so the limit on a call that has
		// no deadline of its own.
		requestTimeout = 300 * time.Millisecond
		// prompt is how long any of these may take on a loaded machine. It is
		// under both of pgdriver's own timeouts, 5s and 10s, so neither of
		// those can be what ended the call.
		prompt = 4 * time.Second
		// roomy is a caller's deadline that is not meant to be what ends a call.
		roomy = time.Minute
	)

	open := func(dsn string) *SQLBackend {
		GinkgoHelper()
		b, err := NewSQLBackend(SQLConfig{Dialect: SQLPostgres, DSN: dsn, RequestTimeout: requestTimeout})
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = b.Close() })
		return b
	}

	// expectPrompt runs fn and fails, rather than hangs, if it does not return.
	expectPrompt := func(fn func() error) error {
		GinkgoHelper()
		result := make(chan error, 1)
		go func() { result <- fn() }()
		var err error
		Eventually(result).WithTimeout(prompt).Should(Receive(&err), "the call is still waiting on a silent server")
		return err
	}

	bg := context.Background()
	ourLimit := ContainSubstring("no answer within 300ms (sql_request_timeout_sec)")
	loginLimit := ContainSubstring("logging in did not finish within 300ms (sql_request_timeout_sec)")
	theSetting := ContainSubstring("sql_request_timeout_sec")
	unknownOutcome := ContainSubstring("the change may or may not have been saved")
	commit := func(b *SQLBackend) error {
		return b.db.RunInTx(bg, nil, func(context.Context, bun.Tx) error { return nil })
	}
	rollback := func(b *SQLBackend) error {
		tx, err := b.db.BeginTx(bg, nil)
		if err != nil {
			return err
		}
		return tx.Rollback()
	}
	readRows := func(b *SQLBackend) error {
		var n []int
		return b.db.NewRaw("SELECT n").Scan(bg, &n)
	}

	Describe("a server that stops answering", func() {
		// None of these gives the driver a deadline: it drops the context for
		// COMMIT, ROLLBACK and result rows, and the rest are called without one.
		DescribeTable("does not hang a call that has no deadline, and names the setting that limits it",
			func(server fakePostgres, named OmegaMatcher, call func(b *SQLBackend) error) {
				b := open(server.start("tcp"))
				err := expectPrompt(func() error { return call(b) })
				Expect(err).To(MatchError(os.ErrDeadlineExceeded))
				Expect(err).To(MatchError(named))
			},
			Entry("connecting", fakePostgres{mute: true}, loginLimit,
				func(b *SQLBackend) error { return b.db.PingContext(bg) }),
			Entry("a ping", fakePostgres{silentAt: "SELECT 1"}, ourLimit,
				func(b *SQLBackend) error { return b.db.PingContext(bg) }),
			Entry("beginning a transaction", fakePostgres{silentAt: "BEGIN"}, ourLimit,
				func(b *SQLBackend) error { _, err := b.db.BeginTx(bg, nil); return err }),
			Entry("committing", fakePostgres{silentAt: "COMMIT"}, ourLimit, commit),
			Entry("rolling back", fakePostgres{silentAt: "ROLLBACK"}, ourLimit, rollback),
			Entry("reading rows", fakePostgres{silentRows: true}, ourLimit, readRows),
		)

		DescribeTable("does not name the setting when a timeout in the DSN ends the call",
			func(server fakePostgres, param string, call func(b *SQLBackend) error) {
				b := open(server.start("tcp") + "&" + param)
				err := expectPrompt(func() error { return call(b) })
				Expect(err).To(MatchError(os.ErrDeadlineExceeded))
				Expect(err).NotTo(MatchError(theSetting))
			},
			Entry("connecting, read_timeout", fakePostgres{mute: true}, "read_timeout=50ms",
				func(b *SQLBackend) error { return b.db.PingContext(bg) }),
			Entry("connecting, timeout", fakePostgres{mute: true}, "timeout=50ms",
				func(b *SQLBackend) error { return b.db.PingContext(bg) }),
			Entry("committing", fakePostgres{silentAt: "COMMIT"}, "read_timeout=50ms", commit),
			Entry("rolling back", fakePostgres{silentAt: "ROLLBACK"}, "read_timeout=50ms", rollback),
			Entry("reading rows", fakePostgres{silentRows: true}, "read_timeout=50ms", readRows),
		)

		It("names the setting when an operation's own limit ends the login it needs", func() {
			b := open((&fakePostgres{mute: true}).start("tcp"))
			Expect(expectPrompt(func() error { return b.EnsureReady(bg) })).To(MatchError(loginLimit))
		})

		It("does not name the setting when the caller's deadline ends the login", func() {
			b := open((&fakePostgres{mute: true}).start("tcp"))
			ctx, cancel := context.WithTimeout(bg, requestTimeout/3)
			defer cancel()
			err := expectPrompt(func() error { return b.db.PingContext(ctx) })
			Expect(err).To(Or(MatchError(os.ErrDeadlineExceeded), MatchError(context.DeadlineExceeded)))
			Expect(err).NotTo(MatchError(theSetting))
		})

		It("does not name the setting when the caller had already given the login up", func() {
			// The driver does not notice, and waits until the limit all the same.
			b := open((&fakePostgres{mute: true}).start("tcp"))
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			time.AfterFunc(requestTimeout/3, cancel)
			err := expectPrompt(func() error { return b.db.PingContext(ctx) })
			Expect(err).To(HaveOccurred())
			Expect(err).NotTo(MatchError(theSetting))
		})

		It("names the setting when the connection notices the login's deadline first", func() {
			connector := pgdriver.NewConnector(pgdriver.WithDSN("postgres://u:p@db/ca?sslmode=disable"))
			connector.Config().Dialer = func(context.Context, string, string) (net.Conn, error) {
				return &earlyConn{by: postgresDeadlineSlack / 2}, nil
			}
			_, err := postgresConnector{connector, requestTimeout}.Connect(bg)
			Expect(err).To(And(MatchError(os.ErrDeadlineExceeded), MatchError(loginLimit)))
		})

		It("does not hang a TLS handshake", func() {
			dsn := (&fakePostgres{muteTLS: true}).start("tcp")
			b := open(strings.Replace(dsn, "sslmode=disable", "sslmode=require", 1))
			err := expectPrompt(func() error { return b.db.PingContext(bg) })
			// The connection's deadline and the context's are the same moment,
			// and either can be what ends the handshake.
			Expect(err).To(Or(MatchError(os.ErrDeadlineExceeded), MatchError(context.DeadlineExceeded)))
			Expect(err).To(MatchError(And(ContainSubstring("TLS handshake failed"), loginLimit)))
		})

		It("does not spend a caller's longer deadline on logging in", func() {
			b := open((&fakePostgres{mute: true}).start("tcp"))
			ctx, cancel := context.WithTimeout(bg, roomy)
			defer cancel()
			Expect(expectPrompt(func() error {
				_, err := b.AcquireLock(ctx, "crl")
				return err
			})).To(And(MatchError(os.ErrDeadlineExceeded), MatchError(loginLimit)))
		})

		It("does not keep a named lock when it will not answer the unlock", func() {
			b := open((&fakePostgres{silentAt: "pg_advisory_unlock"}).start("tcp"))
			lock, err := b.AcquireLock(bg, "crl")
			Expect(err).NotTo(HaveOccurred())
			Expect(expectPrompt(lock.Unlock)).To(MatchError(os.ErrDeadlineExceeded))

			// The session, and with it the server's side of the lock, is gone,
			// and so is this process's.
			Expect(b.db.Stats().OpenConnections).To(BeZero())
			Expect(expectPrompt(func() error {
				_, err := b.AcquireLock(bg, "crl")
				return err
			})).To(Succeed())
		})

		It("does not hang a write", func() {
			b := open((&fakePostgres{stopReading: true}).start("tcp"))
			// More than the socket buffers hold, so the write itself blocks.
			statement := "SELECT '" + strings.Repeat("x", 32<<20) + "'"
			Expect(expectPrompt(func() error {
				_, err := b.db.ExecContext(bg, statement)
				return err
			})).To(And(MatchError(os.ErrDeadlineExceeded), MatchError(ourLimit)))
		})
	})

	Describe("a transaction whose end goes wrong", func() {
		DescribeTable("says that the change may have been saved only when it may have been",
			func(server fakePostgres, param string, unknown bool, end func(b *SQLBackend) error) {
				b := open(server.start("tcp") + param)
				err := expectPrompt(func() error { return end(b) })
				Expect(err).To(HaveOccurred())
				if unknown {
					Expect(err).To(MatchError(unknownOutcome))
				} else {
					Expect(err).NotTo(MatchError(unknownOutcome))
				}
			},
			Entry("no answer to the commit", fakePostgres{silentAt: "COMMIT"}, "", true, commit),
			Entry("no answer within the DSN's timeout", fakePostgres{silentAt: "COMMIT"}, "&read_timeout=50ms", true, commit),
			Entry("connection lost at the commit", fakePostgres{hangUpAt: "COMMIT"}, "", true, commit),
			Entry("commit refused", fakePostgres{refuseAt: "COMMIT", refuseWith: postgresError("ERROR", "40001")}, "", false, commit),
			Entry("session ended by the server, FATAL", fakePostgres{refuseAt: "COMMIT", refuseWith: postgresError("FATAL", "57P01")}, "", true, commit),
			Entry("session ended by the server, PANIC", fakePostgres{refuseAt: "COMMIT", refuseWith: postgresError("PANIC", "XX000")}, "", true, commit),
			Entry("server lost by PgBouncer", fakePostgres{refuseAt: "COMMIT", refuseWith: pgbouncerError}, "", true, commit),
			Entry("server lost by another proxy", fakePostgres{refuseAt: "COMMIT", refuseWith: postgresError("ERROR", "08006")}, "", true, commit),
			Entry("completion unknown to the server", fakePostgres{refuseAt: "COMMIT", refuseWith: postgresError("ERROR", "40003")}, "", true, commit),
			Entry("connection already closed", fakePostgres{}, "", false, func(b *SQLBackend) error {
				conn, err := b.db.Conn(bg)
				Expect(err).NotTo(HaveOccurred())
				defer func() { _ = conn.Close() }()
				tx, err := conn.BeginTx(bg, nil)
				Expect(err).NotTo(HaveOccurred())
				Expect(conn.Raw(func(dc any) error { return dc.(*postgresSession).Close() })).To(Succeed())
				return tx.Commit()
			}),
			Entry("nothing to save", fakePostgres{hangUpAt: "COMMIT"}, "", false, func(b *SQLBackend) error {
				return b.db.RunInTx(bg, &sql.TxOptions{ReadOnly: true}, func(context.Context, bun.Tx) error { return nil })
			}),
			Entry("connection lost at the rollback", fakePostgres{hangUpAt: "ROLLBACK"}, "", false, rollback),
		)
	})

	Describe("a call that has a deadline", func() {
		// The server takes longer than the fallback, so the deadline is what the
		// call has to be living by.
		slow := fakePostgres{delay: 3 * requestTimeout}

		exec := func(b *SQLBackend, timeout time.Duration) error {
			ctx, cancel := context.WithTimeout(bg, timeout)
			defer cancel()
			_, err := b.db.ExecContext(ctx, "UPDATE t")
			return err
		}

		It("is held to that deadline and nothing shorter", func() {
			Expect(exec(open(slow.start("tcp")), roomy)).To(Succeed())
		})

		DescribeTable("is still held to a shorter timeout given in the DSN",
			func(network, param string) {
				dsn := slow.start(network)
				if strings.Contains(dsn, "?") {
					dsn += "&" + param
				} else {
					dsn += "?sslmode=disable&" + param
				}
				Expect(exec(open(dsn), roomy)).To(MatchError(os.ErrDeadlineExceeded))
			},
			Entry("read_timeout, postgres://", "tcp", "read_timeout=100ms"),
			Entry("timeout, postgres://", "tcp", "timeout=100ms"),
			Entry("read_timeout, unix://", "unix", "read_timeout=100ms"),
			Entry("timeout, unix://", "unix", "timeout=100ms"),
		)

		It("is still held to a shorter write_timeout given in the DSN", func() {
			dsn := (&fakePostgres{stopReading: true}).start("tcp")
			b := open(dsn + "&write_timeout=100ms")
			ctx, cancel := context.WithTimeout(bg, roomy)
			defer cancel()
			err := expectPrompt(func() error {
				_, err := b.db.ExecContext(ctx, "SELECT '"+strings.Repeat("x", 32<<20)+"'")
				return err
			})
			Expect(err).To(MatchError(os.ErrDeadlineExceeded))
			Expect(err).NotTo(MatchError(theSetting))
		})

		It("is not reported as our limit on a connection that has used ours", func() {
			b := open((&fakePostgres{silentAt: "SLOW"}).start("tcp"))
			conn, err := b.db.Conn(bg)
			Expect(err).NotTo(HaveOccurred())
			defer func() { _ = conn.Close() }()
			_, err = conn.ExecContext(bg, "UPDATE t")
			Expect(err).NotTo(HaveOccurred())

			ctx, cancel := context.WithTimeout(bg, requestTimeout/3)
			defer cancel()
			err = expectPrompt(func() error {
				_, err := conn.ExecContext(ctx, "SLOW")
				return err
			})
			Expect(err).To(MatchError(os.ErrDeadlineExceeded))
			Expect(err).NotTo(MatchError(theSetting))
		})

		DescribeTable("takes over from our limit, and gives way to it, in what the error says too",
			func(set func(c net.Conn, t time.Time) error, call func(c net.Conn) error) {
				near, far := net.Pipe()
				defer func() { _, _ = near.Close(), far.Close() }()
				conn := &postgresConn{Conn: near, fallback: requestTimeout / 3}
				for range 2 {
					Expect(set(conn, time.Time{})).To(Succeed())
					err := expectPrompt(func() error { return call(conn) })
					Expect(err).To(MatchError(os.ErrDeadlineExceeded))
					Expect(err).To(MatchError(theSetting))

					Expect(set(conn, time.Now().Add(requestTimeout/3))).To(Succeed())
					err = expectPrompt(func() error { return call(conn) })
					Expect(err).To(MatchError(os.ErrDeadlineExceeded))
					Expect(err).NotTo(MatchError(theSetting))
				}
			},
			Entry("SetReadDeadline", net.Conn.SetReadDeadline, readByte),
			Entry("SetWriteDeadline", net.Conn.SetWriteDeadline, writeByte),
			Entry("SetDeadline, reading", net.Conn.SetDeadline, readByte),
			Entry("SetDeadline, writing", net.Conn.SetDeadline, writeByte),
		)

		It("reads a DSN timeout of 0 as no timeout", func() {
			Expect(exec(open(slow.start("tcp")+"&timeout=0"), roomy)).To(Succeed())
		})
	})

	Describe("waiting for a lock another replica holds", func() {
		var b *SQLBackend

		BeforeEach(func() {
			b = open((&fakePostgres{silentAt: "pg_advisory_lock"}).start("tcp"))
		})

		// Whichever way the wait ends, the connection may yet be granted the
		// lock, so it must not go back to the pool, and the next caller in this
		// process must not find the name still taken.
		expectNothingKept := func() {
			GinkgoHelper()
			Expect(b.db.Stats().OpenConnections).To(BeZero(), "the abandoned connection was kept")
			local := b.localLockFor("crl")
			Expect(local.TryLock()).To(BeTrue(), "the process-local lock was kept")
			local.Unlock()
		}

		It("stops as soon as the wait is cancelled", func() {
			ctx, cancel := context.WithTimeout(bg, roomy)
			defer cancel()
			time.AfterFunc(requestTimeout, cancel)
			Expect(expectPrompt(func() error {
				_, err := b.AcquireLock(ctx, "crl")
				return err
			})).To(MatchError(context.Canceled))
			expectNothingKept()
		})

		It("stops after the request timeout when the caller has no deadline, and says so", func() {
			err := expectPrompt(func() error {
				_, err := b.AcquireLock(bg, "crl")
				return err
			})
			Expect(err).To(MatchError(os.ErrDeadlineExceeded))
			Expect(err).To(MatchError(And(ContainSubstring(`lock "crl"`), ContainSubstring("sql_request_timeout_sec"),
				ContainSubstring("another vx-cadno or a migration probably holds it"))))
			Expect(err).NotTo(MatchError(ContainSubstring("DSN")))
			expectNothingKept()
		})

		It("does not name the request timeout when a timeout in the DSN ends the wait", func() {
			b = open((&fakePostgres{silentAt: "pg_advisory_lock"}).start("tcp") + "&read_timeout=50ms")
			err := expectPrompt(func() error {
				_, err := b.AcquireLock(bg, "crl")
				return err
			})
			Expect(err).To(MatchError(And(ContainSubstring("a timeout set in the DSN ran out"),
				ContainSubstring("another vx-cadno or a migration probably holds it"))))
			Expect(err).NotTo(MatchError(theSetting))
			expectNothingKept()
		})

		It("gives the lock up if the wait is cancelled just as it is granted", func() {
			b = open((&fakePostgres{}).start("tcp"))
			ctx, cancel := context.WithTimeout(bg, roomy)
			defer cancel()
			b.db = b.db.WithQueryHook(afterQuery(cancel))
			Expect(expectPrompt(func() error {
				_, err := b.AcquireLock(ctx, "crl")
				return err
			})).To(MatchError(context.Canceled))
			expectNothingKept()
		})

		It("reports the caller's deadline as such", func() {
			ctx, cancel := context.WithTimeout(bg, requestTimeout)
			defer cancel()
			err := expectPrompt(func() error {
				_, err := b.AcquireLock(ctx, "crl")
				return err
			})
			Expect(errors.Is(err, context.DeadlineExceeded)).To(BeTrue(), "%v", err)
			expectNothingKept()
		})

		It("reports the caller's deadline as such when the connection notices it first", func() {
			// The connection's deadline and the context's own timer fire at the
			// same moment, so the spec above can end either way. This context has
			// no timer, which leaves only the connection's deadline.
			ctx := timerlessContext{Context: bg, deadline: time.Now().Add(requestTimeout)}
			Expect(expectPrompt(func() error {
				_, err := b.AcquireLock(ctx, "crl")
				return err
			})).To(MatchError(context.DeadlineExceeded))
			expectNothingKept()
		})
	})
})

// timerlessContext reports a deadline but never ends when it passes.
type timerlessContext struct {
	context.Context
	deadline time.Time
}

func (c timerlessContext) Deadline() (time.Time, bool) { return c.deadline, true }

func readByte(c net.Conn) error  { _, err := c.Read(make([]byte, 1)); return err }
func writeByte(c net.Conn) error { _, err := c.Write([]byte("x")); return err }

// earlyConn is a connection on which nothing is ever answered, and which notices
// a read deadline by before it is due.
type earlyConn struct {
	net.Conn
	by       time.Duration
	deadline time.Time
}

func (c *earlyConn) Write(p []byte) (int, error)       { return len(p), nil }
func (c *earlyConn) SetWriteDeadline(time.Time) error  { return nil }
func (c *earlyConn) SetReadDeadline(t time.Time) error { c.deadline = t; return nil }
func (c *earlyConn) Read([]byte) (int, error) {
	time.Sleep(time.Until(c.deadline.Add(-c.by)))
	return 0, os.ErrDeadlineExceeded
}
