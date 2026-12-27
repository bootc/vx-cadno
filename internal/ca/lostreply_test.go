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

package ca_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

var errLostReply = errors.New("simulated: connection reset by peer")

// lostReplyBackend makes inventory changes and loses the replies: it saves what
// it is asked to, and tells the caller something else.
type lostReplyBackend struct {
	*storage.SQLBackend
	// loseAppends is how many of the next appends get no reply.
	loseAppends int
	// failAppends is how many appends after those fail without being made.
	failAppends int
	// failDeletes makes deleting a certificate fail.
	failDeletes bool
	// prune, if set, stands in for PruneEntries, and gets the real one.
	prune func(prune pruneFunc) ([]storage.InventoryEntry, error)
	// failReads makes reads of the inventory fail once a prune has run.
	failReads, pruned bool
	// failLatest makes looking up a subject's newest serial fail.
	failLatest bool
	// failCRLPuts is how many of the next CRL writes fail.
	failCRLPuts int
}

// pruneFunc prunes, keeping the serials in spare whatever the caller wanted.
type pruneFunc func(spare ...string) []storage.InventoryEntry

func (b *lostReplyBackend) AppendEntry(ctx context.Context, rec storage.CertRecord, newHead func([]byte) []byte) error {
	if b.loseAppends == 0 && b.failAppends > 0 {
		b.failAppends--
		return errLostReply
	}
	err := b.SQLBackend.AppendEntry(ctx, rec, newHead)
	if b.loseAppends > 0 {
		b.loseAppends--
		Expect(err).NotTo(HaveOccurred(), "the append itself must be made")
		return errLostReply
	}
	return err
}

func (b *lostReplyBackend) Delete(ctx context.Context, key string) error {
	if b.failDeletes {
		return errLostReply
	}
	return b.SQLBackend.Delete(ctx, key)
}

func (b *lostReplyBackend) PruneEntries(ctx context.Context, keep func(storage.InventoryEntry) bool,
	advanceHead func([]byte, storage.InventoryEntry) []byte) ([]storage.InventoryEntry, error) {
	b.pruned = true
	if b.prune == nil {
		return b.SQLBackend.PruneEntries(ctx, keep, advanceHead)
	}
	return b.prune(func(spare ...string) []storage.InventoryEntry {
		removed, err := b.SQLBackend.PruneEntries(ctx, func(e storage.InventoryEntry) bool {
			return keep(e) || slices.Contains(spare, e.Serial)
		}, advanceHead)
		Expect(err).NotTo(HaveOccurred(), "the prune itself must be made")
		return removed
	})
}

func (b *lostReplyBackend) Entries(ctx context.Context) ([]storage.InventoryEntry, error) {
	if b.failReads && b.pruned {
		return nil, errLostReply
	}
	return b.SQLBackend.Entries(ctx)
}

func (b *lostReplyBackend) LatestSerialForSubject(ctx context.Context, subject string) (string, error) {
	if b.failLatest {
		return "", errLostReply
	}
	return b.SQLBackend.LatestSerialForSubject(ctx, subject)
}

func (b *lostReplyBackend) Put(ctx context.Context, key string, data []byte, kind storage.BlobKind) error {
	if key == storage.KeyCRL && b.failCRLPuts > 0 {
		b.failCRLPuts--
		return errors.New("simulated CRL write failure")
	}
	return b.SQLBackend.Put(ctx, key, data, kind)
}

var _ = Describe("An inventory change whose reply is lost (#906)", func() {
	const subject = "node1.example.com"

	var (
		ctx     context.Context
		backend *lostReplyBackend
		store   *storage.StorageService
		myCA    *ca.CA
		logs    *bytes.Buffer
	)

	parse := func(certPEM []byte) *x509.Certificate {
		GinkgoHelper()
		block, _ := pem.Decode(certPEM)
		Expect(block).NotTo(BeNil())
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return cert
	}
	hex := func(cert *x509.Certificate) string { return strings.ToUpper(cert.SerialNumber.Text(16)) }
	generate := func(name string) *x509.Certificate {
		GinkgoHelper()
		res, err := myCA.Generate(ctx, name, nil)
		Expect(err).NotTo(HaveOccurred())
		return parse(res.CertificatePEM)
	}
	renew := func(presented *x509.Certificate) *x509.Certificate {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		out, err := myCA.Renew(ctx, subject, csrPEM, presented)
		Expect(err).NotTo(HaveOccurred())
		return parse(out)
	}
	// mint signs a certificate with the CA key that vx-cadno has no record of.
	mint := func(serial int64, name string, notAfter time.Time) []byte {
		GinkgoHelper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: notAfter.AddDate(-1, 0, 0), NotAfter: notAfter, DNSNames: []string{name}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, myCA.CACert, myCA.CAKey.Public(), myCA.CAKey)
		Expect(err).NotTo(HaveOccurred())
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	onCRL := func() (serials []string) {
		GinkgoHelper()
		for _, e := range parseStoredCRL(store).RevokedCertificateEntries {
			serials = append(serials, strings.ToUpper(e.SerialNumber.Text(16)))
		}
		return serials
	}
	listed := func() (serials []string) {
		GinkgoHelper()
		entries, err := backend.SQLBackend.Entries(ctx)
		Expect(err).NotTo(HaveOccurred())
		for _, e := range entries {
			serials = append(serials, strings.ToUpper(strings.TrimLeft(e.Serial, "0")))
		}
		return serials
	}

	BeforeEach(func() {
		ctx = context.Background()
		dir := GinkgoT().TempDir()
		inner, err := storage.NewSQLBackend(storage.SQLConfig{
			Dialect: storage.SQLitePure, DSN: "file:" + filepath.Join(dir, "ca.db"),
		})
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(inner.Close)
		Expect(inner.EnsureReady(ctx)).To(Succeed())
		backend = &lostReplyBackend{SQLBackend: inner}
		store = storage.NewWithBackend(backend, filepath.Join(dir, "private"))
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		myCA.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		Expect(myCA.Init(ctx)).To(Succeed())

		logs = &bytes.Buffer{}
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
		DeferCleanup(func() { slog.SetDefault(orig) })
	})

	// list records a certificate for subject that is newer than the one its
	// holder has. That is how #906 left a renewal: recorded, and reported as
	// failed.
	list := func(serial string) {
		GinkgoHelper()
		now := time.Now()
		Expect(store.AppendInventory(ctx, storage.FormatInventoryLine(serial, now, now.AddDate(1, 0, 0), subject))).To(Succeed())
	}

	Describe("during a renewal with a CSR", func() {
		It("renews, and retires the certificate presented", func() {
			first := generate(subject)
			backend.loseAppends = 1

			second := renew(first)
			Expect(backend.loseAppends).To(BeZero(), "precondition: a reply was lost")
			Expect(listed()).To(Equal([]string{hex(first), hex(second)}))
			Expect(onCRL()).To(ConsistOf(hex(first)))
			stored, err := store.GetCert(ctx, subject)
			Expect(err).NotTo(HaveOccurred())
			Expect(hex(parse(stored))).To(Equal(hex(second)), "the client and the store have the same one")
		})

		It("retires both the certificate presented and a newer one that is listed", func() {
			first := generate(subject)
			list("BEEF")
			second := renew(first)
			Expect(onCRL()).To(ConsistOf(hex(first), "BEEF"))
			Expect(listed()).To(Equal([]string{hex(first), "BEEF", hex(second)}))
		})

		It("records both for the sweep when there is an overlap window", func() {
			myCA.SupersedeAfter = time.Hour
			first := generate(subject)
			list("BEEF")
			renew(first)
			Expect(onCRL()).To(BeEmpty())
			pending, err := backend.Get(ctx, storage.KeySuperseded)
			Expect(err).NotTo(HaveOccurred())
			Expect(strings.ToUpper(string(pending))).To(And(ContainSubstring(hex(first)), ContainSubstring("BEEF")))
		})

		It("retires the other when one cannot be retired", func() {
			first := generate(subject)
			list("BEEF")
			failures := myCA.SupersedeFailures()
			backend.failCRLPuts = 1
			renew(first)
			Expect(backend.failCRLPuts).To(BeZero(), "precondition: a CRL write failed")
			Expect(onCRL()).To(ContainElement("BEEF"))
			Expect(myCA.SupersedeFailures()).To(Equal(failures + 1))
			Expect(logs.String()).To(ContainSubstring("Renew: failed to retire replaced certificate"))
		})

		It("stops when the newest certificate cannot be looked up", func() {
			first := generate(subject)
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			backend.failLatest = true
			_, err = myCA.Renew(ctx, subject, csrPEM, first)
			Expect(err).To(MatchError(errLostReply))
			Expect(listed()).To(Equal([]string{hex(first)}), "nothing may be issued")
			Expect(onCRL()).To(BeEmpty())
		})
	})

	// An operator's renewal retires what an agent's with the same body does.
	Describe("before an operator's renewal", func() {
		renewStored := func(csrPEM []byte) {
			GinkgoHelper()
			Expect(myCA.RenewStored(ctx, subject, csrPEM)).Error().NotTo(HaveOccurred())
		}

		It("is made good by one with a CSR, which retires both certificates", func() {
			first := generate(subject)
			list("BEEF")
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			renewStored(csrPEM)
			Expect(onCRL()).To(ConsistOf(hex(first), "BEEF"))
		})

		It("retires the other when one cannot be retired", func() {
			generate(subject)
			list("BEEF")
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			failures := myCA.SupersedeFailures()
			backend.failCRLPuts = 1
			renewStored(csrPEM)
			Expect(backend.failCRLPuts).To(BeZero(), "precondition: a CRL write failed")
			Expect(onCRL()).To(ContainElement("BEEF"))
			Expect(myCA.SupersedeFailures()).To(Equal(failures + 1))
			Expect(logs.String()).To(ContainSubstring("RenewStored: failed to retire replaced certificate"))
		})

		It("is left as it is by one without, which retires the stored certificate", func() {
			first := generate(subject)
			list("BEEF")
			renewStored(nil)
			Expect(onCRL()).To(ConsistOf(hex(first)))
		})

		It("stops one with a CSR when the newest certificate cannot be looked up", func() {
			first := generate(subject)
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			backend.failLatest = true
			_, err = myCA.RenewStored(ctx, subject, csrPEM)
			Expect(err).To(MatchError(errLostReply))
			Expect(listed()).To(Equal([]string{hex(first)}), "nothing may be issued")
			Expect(onCRL()).To(BeEmpty())
		})
	})

	It("does not fail an import", func() {
		certPEM := mint(0xF00D, "imported.example.com", time.Now().AddDate(1, 0, 0))
		backend.loseAppends = 1
		result, err := myCA.ImportCertificate(ctx, "imported.example.com", certPEM)
		Expect(err).NotTo(HaveOccurred())
		Expect(result.Imported).To(BeTrue())
		Expect(backend.loseAppends).To(BeZero(), "precondition: a reply was lost")
		Expect(listed()).To(ConsistOf("F00D"))
		Expect(store.HasCert(ctx, "imported.example.com")).To(BeTrue())
	})

	// docs/api.md tells an operator what each of these leaves.
	Describe("during an import that then fails", func() {
		const name = "imported.example.com"
		var certPEM []byte
		importCert := func() (*ca.ImportResult, error) { return myCA.ImportCertificate(ctx, name, certPEM) }

		BeforeEach(func() { certPEM = mint(0xF00D, name, time.Now().AddDate(1, 0, 0)) })

		It("leaves a serial that cannot be imported again, and can be revoked", func() {
			backend.loseAppends, backend.failAppends = 1, 1
			_, err := importCert()
			Expect(err).To(MatchError(ContainSubstring("whether it was recorded is not known")))
			Expect(backend.failAppends).To(BeZero(), "precondition: the second attempt failed")
			Expect(store.HasCert(ctx, name)).To(BeFalse())
			Expect(listed()).To(ConsistOf("F00D"))

			Expect(importCert()).Error().To(MatchError(ca.ErrSerialExists))
			Expect(store.HasCert(ctx, name)).To(BeFalse())
			Expect(myCA.Revoke(ctx, name)).To(BeTrue())
			Expect(onCRL()).To(ConsistOf("F00D"))
		})

		It("imports the certificate the next time if nothing was recorded", func() {
			backend.failAppends = 2
			Expect(importCert()).Error().To(MatchError(ContainSubstring("whether it was recorded is not known")))
			Expect(listed()).To(BeEmpty())

			result, err := importCert()
			Expect(err).NotTo(HaveOccurred())
			Expect(result.Imported).To(BeTrue())
			Expect(listed()).To(ConsistOf("F00D"))
		})

		It("reports the certificate as already imported if it could not be deleted", func() {
			backend.failAppends, backend.failDeletes = 2, true
			Expect(importCert()).Error().To(MatchError(ContainSubstring("whether it was recorded is not known")))
			Expect(logs.String()).To(ContainSubstring("Failed to roll back cert after inventory write failure"))
			backend.failDeletes = false

			result, err := importCert()
			Expect(err).NotTo(HaveOccurred())
			Expect(result.Imported).To(BeFalse())
			Expect(store.HasCert(ctx, name)).To(BeTrue())
			Expect(listed()).To(BeEmpty())
		})
	})

	Describe("during the cleanup of expired certificates", func() {
		// expire records, stores and revokes an expired certificate for name.
		expire := func(serial int64, name string) {
			GinkgoHelper()
			certPEM := mint(serial, name, time.Now().AddDate(-1, 0, 0))
			cert := parse(certPEM)
			Expect(store.SaveCert(ctx, name, certPEM)).To(Succeed())
			Expect(store.AppendInventory(ctx, storage.FormatInventoryLine(
				hex(cert), cert.NotBefore, cert.NotAfter, name))).To(Succeed())
			Expect(myCA.Revoke(ctx, name)).To(BeTrue())
		}
		BeforeEach(func() {
			expire(0xA1, "old1.example.com")
			expire(0xA2, "old2.example.com")
			Expect(onCRL()).To(ConsistOf("A1", "A2"), "precondition")
		})

		DescribeTable("clears up after what was removed",
			func(prune func(pruneFunc) ([]storage.InventoryEntry, error)) {
				backend.prune = prune
				Expect(myCA.CleanupExpiredCerts(ctx, 0)).To(Equal(2))
				Expect(listed()).To(BeEmpty())
				Expect(onCRL()).To(BeEmpty())
				Expect(store.HasCert(ctx, "old1.example.com")).To(BeFalse())
				Expect(store.HasCert(ctx, "old2.example.com")).To(BeFalse())
				Expect(logs.String()).To(ContainSubstring("the inventory prune removed entries without reporting them"))
			},
			Entry("when the prune reports an error", func(p pruneFunc) ([]storage.InventoryEntry, error) {
				p()
				return nil, errLostReply
			}),
			Entry("when the prune reports that it removed nothing", func(p pruneFunc) ([]storage.InventoryEntry, error) {
				p()
				return nil, nil
			}),
			Entry("when the prune reports some of what it removed", func(p pruneFunc) ([]storage.InventoryEntry, error) {
				return p()[:1], errLostReply
			}),
		)

		It("leaves alone what is still listed, and reports the error", func() {
			backend.prune = func(p pruneFunc) ([]storage.InventoryEntry, error) {
				p("A2")
				return nil, errLostReply
			}
			removed, err := myCA.CleanupExpiredCerts(ctx, 0)
			Expect(err).To(MatchError(errLostReply))
			Expect(removed).To(Equal(1))
			Expect(listed()).To(ConsistOf("A2"))
			Expect(onCRL()).To(ConsistOf("A2"))
			Expect(store.HasCert(ctx, "old2.example.com")).To(BeTrue())
		})

		It("changes nothing and reports the error when nothing was removed", func() {
			backend.prune = func(pruneFunc) ([]storage.InventoryEntry, error) { return nil, errLostReply }
			removed, err := myCA.CleanupExpiredCerts(ctx, 0)
			Expect(err).To(MatchError(errLostReply))
			Expect(removed).To(BeZero())
			Expect(onCRL()).To(ConsistOf("A1", "A2"))
			Expect(logs.String()).NotTo(ContainSubstring("without reporting them"))
		})

		It("says so when it cannot tell what was removed", func() {
			backend.failReads = true
			backend.prune = func(p pruneFunc) ([]storage.InventoryEntry, error) {
				p()
				return nil, nil
			}
			removed, err := myCA.CleanupExpiredCerts(ctx, 0)
			Expect(err).To(MatchError(And(ContainSubstring("could not tell whether 2 expired inventory entries were removed"),
				ContainSubstring("stay on the CRL"))))
			Expect(err).To(MatchError(errLostReply))
			Expect(removed).To(BeZero())
		})
	})
})
