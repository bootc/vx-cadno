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
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// lossyProxy forwards TCP connections to a storage server. Once told to, it
// lets one request through, waits for the server to have acted on it, and cuts
// the connection without passing the reply on.
type lossyProxy struct {
	addr, target string

	mu     sync.Mutex
	marks  []string
	landed func() bool
	lost   bool
}

func newLossyProxy(target string) *lossyProxy {
	GinkgoHelper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(ln.Close)
	p := &lossyProxy{addr: ln.Addr().String(), target: target}
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go p.forward(client)
		}
	}()
	return p
}

// loseReply arms the proxy. The reply it loses is the one to the request that
// contains the last of marks, on a connection that has carried the others before
// it. landed reports, from a connection of its own, that the server has acted.
func (p *lossyProxy) loseReply(landed func() bool, marks ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.marks, p.landed, p.lost = marks, landed, false
}

// lostReply reports whether the proxy has lost the reply it was told to lose.
func (p *lossyProxy) lostReply() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lost
}

func (p *lossyProxy) forward(client net.Conn) {
	defer client.Close()
	server, err := net.Dial("tcp", p.target)
	if err != nil {
		return
	}
	defer server.Close()

	var mu sync.Mutex
	muted := false
	go func() {
		defer client.Close()
		buf := make([]byte, 64<<10)
		for {
			n, err := server.Read(buf)
			mu.Lock()
			if !muted && n > 0 {
				_, _ = client.Write(buf[:n])
			}
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()

	seen := 0
	buf := make([]byte, 64<<10)
	for {
		n, err := client.Read(buf)
		if err != nil {
			return
		}
		landed := p.match(buf[:n], &seen)
		if landed != nil {
			mu.Lock()
			muted = true
			mu.Unlock()
		}
		if _, err := server.Write(buf[:n]); err != nil {
			return
		}
		if landed == nil {
			continue
		}
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if landed() {
				p.mu.Lock()
				p.lost = true
				p.mu.Unlock()
				return
			}
		}
		return
	}
}

// match counts the marks request carries on from seen, and after the last one
// disarms the proxy and returns its landed.
func (p *lossyProxy) match(request []byte, seen *int) func() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for *seen < len(p.marks) && bytes.Contains(request, []byte(p.marks[*seen])) {
		*seen++
	}
	if len(p.marks) == 0 || *seen < len(p.marks) {
		return nil
	}
	p.marks = nil
	return p.landed
}

// lossyStore is a store on a real server, or one that speaks its protocol, that
// is reached through a lossyProxy.
type lossyStore struct {
	proxy *lossyProxy
	svc   *StorageService
	// direct reaches the same store without the proxy.
	direct InventoryStore
	// appendMarks and pruneMarks pick out the request that commits an append
	// and a prune; see loseReply.
	appendMarks, pruneMarks []string
}

func lostReplyRecord(serial, subject string) (string, *CertProjection) {
	return serial + " 2024-01-01T00:00:00UTC 2029-01-01T00:00:00UTC /" + subject,
		&CertProjection{Fingerprint: "AA:" + serial}
}

// itSettlesLostReplies checks that an inventory change the server made is not
// taken for one it did not make when only its reply is lost (#906).
func itSettlesLostReplies(open func() lossyStore) {
	var (
		ctx  = context.Background()
		s    lossyStore
		live func(serial string) bool
		logs *bytes.Buffer
	)

	BeforeEach(func() {
		s = open()
		live = func(serial string) bool {
			_, err := s.direct.RecordBySerial(ctx, serial)
			return err == nil
		}
		// One of each first, so that Redis has the scripts and the request whose
		// reply is lost is the one that runs them.
		for _, serial := range []string{"A1", "A2"} {
			line, proj := lostReplyRecord(serial, "node")
			Expect(s.svc.AppendInventoryRecord(ctx, line, proj)).To(Succeed())
		}
		Expect(s.svc.PruneInventory(ctx, keepNotSerial("A1"))).To(HaveLen(1))

		logs = &bytes.Buffer{}
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
		DeferCleanup(slog.SetDefault, orig)
	})

	It("reports an append that was made as made", func() {
		s.proxy.loseReply(func() bool { return live("B1") }, s.appendMarks...)
		line, proj := lostReplyRecord("B1", "node")
		Expect(s.svc.AppendInventoryRecord(ctx, line, proj)).To(Succeed())
		Expect(s.proxy.lostReply()).To(BeTrue(), "precondition: the reply was lost")

		entries, err := s.svc.InventoryEntries(ctx) // verifies the chain
		Expect(err).NotTo(HaveOccurred())
		Expect(entries).To(HaveLen(2), "recorded once")
		// However it was recovered, or nobody learns that replies are being lost.
		Expect(strings.Count(logs.String(), "An inventory write failed, but the entry is recorded")).To(Equal(1), logs.String())
		Expect(logs.String()).To(ContainSubstring("serial=B1 subject=node error="))
	})

	It("still refuses the serial of another certificate, and of the same one again", func() {
		line, proj := lostReplyRecord("A2", "node")
		Expect(s.svc.AppendInventoryRecord(ctx, line, proj)).To(MatchError(ErrDuplicateSerial))
		line, proj = lostReplyRecord("A2", "other")
		Expect(s.svc.AppendInventoryRecord(ctx, line, proj)).To(MatchError(ErrDuplicateSerial))
	})

	It("can tell that a prune was made", func() {
		// Only a definite answer will do: a read that failed says nothing.
		gone := func(serial string) bool {
			_, err := s.direct.RecordBySerial(ctx, serial)
			return errors.Is(err, fs.ErrNotExist)
		}
		asked := []InventoryEntry{}
		removed, err := s.svc.PruneInventory(ctx, func(e InventoryEntry) bool {
			if len(asked) == 0 {
				s.proxy.loseReply(func() bool { return gone("A2") }, s.pruneMarks...)
			}
			asked = append(asked, e)
			return false
		})
		Expect(s.proxy.lostReply()).To(BeTrue(), "precondition: the reply was lost")
		// The backends differ in whether there is an error, and that is why
		// the caller has to ask.
		Expect(removed).To(BeEmpty(), "err: %v", err)
		Expect(asked).To(HaveLen(1))
		Expect(s.svc.Unlisted(ctx, asked)).To(Equal(asked))
	})

	It("looks an entry up by its serial", func() {
		rec, err := s.direct.RecordBySerial(ctx, "A2")
		Expect(err).NotTo(HaveOccurred())
		Expect(rec.InventoryEntry).To(Equal(InventoryEntry{Serial: "A2", Subject: "node",
			NotBefore: "2024-01-01T00:00:00UTC", NotAfter: "2029-01-01T00:00:00UTC"}))
		Expect(rec.Fingerprint).To(Equal("AA:A2"))
		Expect(s.direct.RecordBySerial(ctx, "FF")).Error().To(MatchError(fs.ErrNotExist))
	})
}

var _ = Describe("Redis lost replies", func() {
	itSettlesLostReplies(func() lossyStore {
		mr, direct, stop := newMiniredis()
		DeferCleanup(stop)
		return lossyRedis(mr.Addr(), direct, redisTestPrefix)
	})

	It("refuses a serial that a legacy inventory lists twice", func() {
		_, cli, stop := newMiniredis()
		defer stop()
		ctx := context.Background()
		b := newRedisBackend(cli, redisTestPrefix)
		Expect(cli.HSet(ctx, invKey(redisInvSerialSub), "D1", serialAmbiguous).Err()).To(Succeed())
		Expect(b.RecordBySerial(ctx, "D1")).Error().To(MatchError(ErrDuplicateSerial))
	})
})

// lossyRedis returns the store under prefix on the server at addr, which cli
// reaches directly.
func lossyRedis(addr string, cli redis.UniversalClient, prefix string) lossyStore {
	GinkgoHelper()
	proxy := newLossyProxy(addr)
	proxied := redis.NewClient(&redis.Options{Addr: proxy.addr})
	DeferCleanup(proxied.Close)
	return lossyStore{proxy: proxy, svc: readyInventory(newRedisBackend(proxied, prefix)),
		direct:      newRedisBackend(cli, prefix),
		appendMarks: []string{`"not_after"`}, pruneMarks: []string{"evalsha"}}
}

var _ = DescribeTable("Unlisted tells what a prune removed from what it left",
	func(open func() *StorageService) {
		ctx := context.Background()
		svc := open()
		var all []InventoryEntry
		// The entries as a prune hands them to its caller.
		Expect(svc.PruneInventory(ctx, func(e InventoryEntry) bool {
			all = append(all, e)
			return true
		})).To(BeEmpty())
		Expect(all).To(HaveLen(len(sampleInventoryLines)))
		Expect(svc.Unlisted(ctx, all)).To(BeEmpty())

		removed, err := svc.PruneInventory(ctx, func(e InventoryEntry) bool { return e != all[1] })
		Expect(err).NotTo(HaveOccurred())
		Expect(removed).To(HaveLen(1))
		Expect(svc.Unlisted(ctx, all)).To(Equal(all[1:2]))
	},
	Entry("on SQLite", func() *StorageService {
		svc, _ := newInventoryService()
		return svc
	}),
	Entry("on the filesystem", newFilesystemInventoryService),
	Entry("on Redis", func() *StorageService {
		svc, _, _, stop := newRedisInventoryService()
		DeferCleanup(stop)
		return svc
	}),
)

func readyInventory(b Backend) *StorageService {
	GinkgoHelper()
	svc := NewWithBackend(b, "")
	Expect(svc.TouchInventory(context.Background())).To(Succeed())
	Expect(svc.InitHMAC(context.Background())).To(Succeed())
	return svc
}

// faultyAppendBackend gives each AppendEntry in turn to the next of faults,
// which decides what the caller is told and whether anything is written.
type faultyAppendBackend struct {
	*SQLBackend
	faults  []func(write func() error) error
	appends int
	readErr error
}

func (b *faultyAppendBackend) AppendEntry(ctx context.Context, rec CertRecord, newHead func([]byte) []byte) error {
	write := func() error { return b.SQLBackend.AppendEntry(ctx, rec, newHead) }
	b.appends++
	if b.appends > len(b.faults) {
		return write()
	}
	return b.faults[b.appends-1](write)
}

func (b *faultyAppendBackend) RecordBySerial(ctx context.Context, serial string) (CertRecord, error) {
	if b.readErr != nil {
		return CertRecord{}, b.readErr
	}
	return b.SQLBackend.RecordBySerial(ctx, serial)
}

var _ = Describe("An inventory append that fails", func() {
	var (
		ctx     = context.Background()
		b       *faultyAppendBackend
		svc     *StorageService
		errDrop = errors.New("connection reset by peer")

		lost = func(write func() error) error {
			Expect(write()).To(Succeed())
			return errDrop
		}
		refused = func(func() error) error { return errDrop }
	)

	BeforeEach(func() {
		b = &faultyAppendBackend{SQLBackend: newSQLiteBackend()}
		svc = readyInventory(b)
	})

	add := func() error {
		line, proj := lostReplyRecord("E1", "node")
		return svc.AppendInventoryRecord(ctx, line, proj)
	}

	DescribeTable("succeeds if the entry ends up recorded once, and says what went wrong",
		func(fault func(func() error) error) {
			var logs bytes.Buffer
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			DeferCleanup(slog.SetDefault, orig)
			b.faults = []func(func() error) error{fault}

			Expect(add()).To(Succeed())
			Expect(b.appends).To(Equal(2))
			Expect(svc.InventoryEntries(ctx)).To(HaveLen(1))
			Expect(logs.String()).To(MatchRegexp(`level=WARN .*serial=E1 subject=node error="connection reset by peer"`))
		},
		Entry("when the first attempt was made", lost),
		Entry("when the first attempt was not made", refused),
	)

	DescribeTable("reports a duplicate if the serial turns out to be another certificate's",
		func(line, fingerprint string) {
			b.faults = []func(func() error) error{func(func() error) error {
				rec, ok := parseInventoryEntry(line)
				Expect(ok).To(BeTrue())
				Expect(b.SQLBackend.AppendEntry(ctx, CertRecord{InventoryEntry: rec,
					CertProjection: CertProjection{Fingerprint: fingerprint}}, nil)).To(Succeed())
				return errDrop
			}}
			Expect(add()).To(MatchError(ErrDuplicateSerial))
		},
		Entry("for another subject", "E1 2024-01-01T00:00:00UTC 2029-01-01T00:00:00UTC /other", "AA:E1"),
		Entry("with another start", "E1 2024-01-02T00:00:00UTC 2029-01-01T00:00:00UTC /node", "AA:E1"),
		Entry("with another end", "E1 2024-01-01T00:00:00UTC 2029-01-02T00:00:00UTC /node", "AA:E1"),
		Entry("with another fingerprint", "E1 2024-01-01T00:00:00UTC 2029-01-01T00:00:00UTC /node", "BB:E1"),
	)

	It("recognises its entry when the one listed has no fingerprint", func() {
		b.faults = []func(func() error) error{func(func() error) error {
			rec, ok := parseInventoryEntry("E1 2024-01-01T00:00:00UTC 2029-01-01T00:00:00UTC /node")
			Expect(ok).To(BeTrue())
			Expect(b.SQLBackend.AppendEntry(ctx, CertRecord{InventoryEntry: rec}, nil)).To(Succeed())
			return errDrop
		}}
		Expect(add()).To(Succeed())
	})

	It("recognises its entry when only the one listed has a fingerprint", func() {
		b.faults = []func(func() error) error{func(func() error) error {
			rec, ok := parseInventoryEntry("E1 2024-01-01T00:00:00UTC 2029-01-01T00:00:00UTC /node")
			Expect(ok).To(BeTrue())
			Expect(b.SQLBackend.AppendEntry(ctx, CertRecord{InventoryEntry: rec,
				CertProjection: CertProjection{Fingerprint: "AA:E1"}}, nil)).To(Succeed())
			return errDrop
		}}
		Expect(svc.AppendInventory(ctx, "E1 2024-01-01T00:00:00UTC 2029-01-01T00:00:00UTC /node")).To(Succeed())
	})

	It("recognises its entry when neither has a fingerprint", func() {
		b.faults = []func(func() error) error{lost}
		Expect(svc.AppendInventory(ctx, "E1 2024-01-01T00:00:00UTC 2029-01-01T00:00:00UTC /node")).To(Succeed())
	})

	It("says that the outcome is not known when the second attempt fails too", func() {
		errAgain := errors.New("no route to host")
		b.faults = []func(func() error) error{refused, func(func() error) error { return errAgain }}
		err := add()
		Expect(err).To(MatchError(And(ContainSubstring("serial E1"), ContainSubstring("is not known"))))
		Expect(err).To(MatchError(errDrop))
		Expect(err).To(MatchError(errAgain))
		Expect(b.appends).To(Equal(2), "it does not go on trying")
	})

	It("says that the outcome is not known when the entry cannot be read back", func() {
		b.faults = []func(func() error) error{lost}
		b.readErr = errors.New("no route to host")
		err := add()
		Expect(err).To(MatchError(ContainSubstring("is not known")))
		Expect(err).To(MatchError(b.readErr))
		Expect(err).NotTo(MatchError(ErrDuplicateSerial))
	})

	It("does not try again once the caller's time is up", func() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		DeferCleanup(func() { ctx = context.Background() })
		b.faults = []func(func() error) error{func(write func() error) error {
			cancel()
			return errDrop
		}}
		err := add()
		Expect(err).To(MatchError(And(ContainSubstring("is not known"), ContainSubstring("no time to try again"))))
		Expect(err).To(MatchError(errDrop))
		Expect(err).To(MatchError(context.Canceled))
		Expect(b.appends).To(Equal(1))
	})

	DescribeTable("does not try again after a definite refusal",
		func(refusal error) {
			b.faults = []func(func() error) error{func(func() error) error { return refusal }}
			Expect(add()).To(BeIdenticalTo(refusal))
			Expect(b.appends).To(Equal(1))
		},
		Entry("of a duplicate serial", ErrDuplicateSerial),
		Entry("by other writers", errAppendContention),
	)
})
