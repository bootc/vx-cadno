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
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// noListingBackend is a structured backend that cannot list a subject's
// entries but can still find its newest serial, as when the full read etcd and
// Redis need times out.
type noListingBackend struct {
	*storage.SQLBackend
	fail bool
	// listed, if set, runs once, when a listing is about to return.
	listed func()
}

func (b *noListingBackend) EntriesForSubject(ctx context.Context, subject string) ([]storage.InventoryEntry, error) {
	if b.fail {
		return nil, errors.New("simulated backend failure listing " + subject)
	}
	entries, err := b.SQLBackend.EntriesForSubject(ctx, subject)
	if f := b.listed; f != nil {
		b.listed = nil
		f()
	}
	return entries, err
}

// Each certificate a subject holds is a working credential until it is on the
// CRL. Revoking by name used to retire the newest alone, and report success
// with the certificate in use still valid (#908).
var _ = Describe("Revoking a subject that holds several certificates", func() {
	const subject = "node1.example.com"

	var (
		ctx     context.Context
		dir     string
		backend *cleanFailBackend
		store   *storage.StorageService
		myCA    *ca.CA
		logs    *bytes.Buffer
	)

	newCA := func(s *storage.StorageService) *ca.CA {
		GinkgoHelper()
		c := ca.New(s, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		c.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		c.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		// How a renewal leaves the certificate it replaces valid.
		c.RevokeOnAutoRenew = false
		Expect(c.Init(ctx)).To(Succeed())
		return c
	}
	parse := func(certPEM []byte) *x509.Certificate {
		GinkgoHelper()
		block, _ := pem.Decode(certPEM)
		Expect(block).NotTo(BeNil())
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return cert
	}
	openSQLite := func() *storage.SQLBackend {
		GinkgoHelper()
		b, err := storage.NewSQLBackend(storage.SQLConfig{
			Dialect: storage.SQLitePure, DSN: "file:" + filepath.Join(dir, "ca.db"),
		})
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(b.Close)
		Expect(b.EnsureReady(ctx)).To(Succeed())
		return b
	}
	generate := func(c *ca.CA, name string) *x509.Certificate {
		GinkgoHelper()
		res, err := c.Generate(ctx, name, nil)
		Expect(err).NotTo(HaveOccurred())
		return parse(res.CertificatePEM)
	}
	renew := func(cert *x509.Certificate) *x509.Certificate {
		GinkgoHelper()
		renewed, err := myCA.AutoRenew(ctx, cert)
		Expect(err).NotTo(HaveOccurred())
		return parse(renewed)
	}
	hex := func(cert *x509.Certificate) string { return strings.ToUpper(cert.SerialNumber.Text(16)) }
	// list adds an inventory entry for a certificate that is not stored.
	list := func(serial, name string, notAfter time.Time) {
		GinkgoHelper()
		Expect(store.AppendInventory(ctx, storage.FormatInventoryLine(
			serial, notAfter.AddDate(-1, 0, 0), notAfter, name))).To(Succeed())
	}
	putStored := func(certPEM []byte) {
		GinkgoHelper()
		Expect(store.SaveCert(ctx, subject, certPEM)).To(Succeed())
	}
	// onCRL returns the serials on the CRL, and the CRL's number.
	onCRL := func() (serials []string, number *big.Int) {
		GinkgoHelper()
		crl := parseStoredCRL(store)
		for _, e := range crl.RevokedCertificateEntries {
			serials = append(serials, strings.ToUpper(e.SerialNumber.Text(16)))
		}
		return serials, crl.Number
	}
	loggedRevocations := func() []string {
		var serials []string
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, `level=INFO msg="Certificate revoked" subject=`+subject+" serial=") {
				serials = append(serials, line[strings.LastIndex(line, "=")+1:])
			}
		}
		return serials
	}

	BeforeEach(func() {
		ctx = context.Background()
		dir = GinkgoT().TempDir()
		backend = &cleanFailBackend{Backend: storage.NewFilesystemBackend(dir)}
		store = storage.NewWithBackend(backend, filepath.Join(dir, "private"))
		myCA = newCA(store)

		logs = &bytes.Buffer{}
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
		DeferCleanup(func() { slog.SetDefault(orig) })
	})

	DescribeTable("revokes them all in one CRL update, and logs each serial",
		func(act func() error) {
			first := generate(myCA, subject)
			second := renew(first)
			third := renew(second)
			other := generate(myCA, "node1.example.com.test")
			before, number := onCRL()
			Expect(before).To(BeEmpty(), "precondition: the renewals left all three valid")

			Expect(act()).To(Succeed())

			serials, after := onCRL()
			Expect(serials).To(ConsistOf(hex(first), hex(second), hex(third)))
			Expect(serials).NotTo(ContainElement(hex(other)))
			Expect(after).To(Equal(new(big.Int).Add(number, big.NewInt(1))), "one update, not one for each")
			Expect(loggedRevocations()).To(ConsistOf(hex(first), hex(second), hex(third)))
		},
		Entry("through Revoke", func() error {
			revoked, err := myCA.Revoke(ctx, subject)
			Expect(revoked).To(BeTrue())
			return err
		}),
		Entry("through Clean", func() error {
			outcome, err := myCA.Clean(ctx, subject)
			Expect(outcome).To(Equal(ca.CleanOutcome{Revoked: true, Deleted: true}))
			return err
		}),
	)

	Context("when a clean finds only a pending request", func() {
		// As after a clean that revoked the newest certificate alone, once the
		// node has submitted again.
		request := func() {
			GinkgoHelper()
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCSR(ctx, subject, csrPEM)).To(Succeed())
		}
		failedRevokes := func() uint64 { return myCA.CleanFailures()[ca.CleanStepRevoke] }

		It("revokes the certificates the inventory still lists, then deletes the request", func() {
			older := generate(myCA, subject)
			newer := renew(older)
			Expect(myCA.RevokeSerial(ctx, hex(newer), true)).To(BeTrue())
			Expect(store.DeleteCert(ctx, subject)).To(Succeed())
			request()

			Expect(myCA.Clean(ctx, subject)).To(Equal(ca.CleanOutcome{Revoked: true, Deleted: true}))
			serials, _ := onCRL()
			Expect(serials).To(ConsistOf(hex(older), hex(newer)))
			Expect(loggedRevocations()).To(ConsistOf(hex(older)))
			Expect(store.HasCSR(ctx, subject)).To(BeFalse())
		})

		It("only deletes the request when nothing was issued for the name", func() {
			request()
			Expect(myCA.Clean(ctx, subject)).To(Equal(ca.CleanOutcome{Deleted: true}))
			Expect(store.HasCSR(ctx, subject)).To(BeFalse())
			Expect(failedRevokes()).To(BeZero())
			Expect(myCA.CRLUpdateFailures()).To(BeZero())
			Expect(logs.String()).To(MatchRegexp(`level=INFO msg="Clean found no inventory entry .*subject=` + subject))
			Expect(logs.String()).NotTo(ContainSubstring("revocation cannot proceed"))
		})

		DescribeTable("keeps the request when the revocation fails",
			func(fail func(), because string) {
				cert := generate(myCA, subject)
				Expect(store.DeleteCert(ctx, subject)).To(Succeed())
				request()
				fail()

				outcome, err := myCA.Clean(ctx, subject)
				Expect(err).To(MatchError(And(ContainSubstring("whose pending CSR has been kept"), ContainSubstring(because))))
				Expect(err).NotTo(MatchError(ca.ErrNotFound))
				Expect(outcome).To(Equal(ca.CleanOutcome{}))
				Expect(store.HasCSR(ctx, subject)).To(BeTrue())
				Expect(failedRevokes()).To(BeEquivalentTo(1))
				serials, _ := onCRL()
				Expect(serials).NotTo(ContainElement(hex(cert)))
			},
			Entry("at the CRL", func() { backend.failPut = storage.KeyCRL }, "revoking serial"),
			Entry("at the inventory", func() { backend.failGet = storage.KeyInventory }, "listing the certificates"),
		)

		It("does not revoke anything when there is no request either", func() {
			cert := generate(myCA, subject)
			Expect(store.DeleteCert(ctx, subject)).To(Succeed())
			Expect(myCA.Clean(ctx, subject)).Error().To(MatchError(ca.ErrNotFound))
			serials, _ := onCRL()
			Expect(serials).To(BeEmpty())
			Expect(myCA.Revoke(ctx, subject)).To(BeTrue(), "a revocation by name still can")
			serials, _ = onCRL()
			Expect(serials).To(ConsistOf(hex(cert)))
		})
	})

	It("revokes what is left when the newest is revoked already", func() {
		older := generate(myCA, subject)
		newer := renew(older)
		Expect(myCA.RevokeSerial(ctx, hex(newer), true)).To(BeTrue())

		Expect(myCA.Revoke(ctx, subject)).To(BeTrue(), "it revoked something")
		serials, number := onCRL()
		Expect(serials).To(ConsistOf(hex(older), hex(newer)))
		Expect(loggedRevocations()).To(ConsistOf(hex(older)), "only the one it revoked")

		// Repeating it changes nothing, and signs nothing.
		Expect(myCA.Revoke(ctx, subject)).To(BeFalse())
		_, after := onCRL()
		Expect(after).To(Equal(number))
	})

	It("leaves out those that have expired, except the newest", func() {
		yesterday, tomorrow := time.Now().Add(-24*time.Hour), time.Now().Add(24*time.Hour)
		list("A1", subject, yesterday)
		list("A2", subject, tomorrow)
		list("A3", subject, yesterday)
		list("A4", subject, yesterday)
		Expect(myCA.Revoke(ctx, subject)).To(BeTrue())
		serials, _ := onCRL()
		Expect(serials).To(ConsistOf("A2", "A4"))
	})

	It("counts an entry whose expiry it cannot read as unexpired", func() {
		Expect(store.AppendInventory(ctx, "B1 2024-01-01T00:00:00UTC whenever /"+subject)).To(Succeed())
		list("B2", subject, time.Now().Add(time.Hour))
		Expect(myCA.Revoke(ctx, subject)).To(BeTrue())
		serials, _ := onCRL()
		Expect(serials).To(ConsistOf("B1", "B2"))
	})

	It("passes over an older entry whose serial is malformed, and says so", func() {
		Expect(store.AppendInventory(ctx, "NOTHEX 2024-01-01T00:00:00UTC 2099-01-01T00:00:00UTC /"+subject)).
			To(Succeed())
		cert := generate(myCA, subject)
		Expect(myCA.Revoke(ctx, subject)).To(BeTrue())
		serials, _ := onCRL()
		Expect(serials).To(ConsistOf(hex(cert)))
		Expect(logs.String()).To(MatchRegexp(`level=WARN .*NOTHEX`))
	})

	It("revokes the others when the newest entry's serial is malformed, and fails", func() {
		cert := generate(myCA, subject)
		Expect(store.AppendInventory(ctx, "NOTHEX 2024-01-01T00:00:00UTC 2099-01-01T00:00:00UTC /"+subject)).
			To(Succeed())
		revoked, err := myCA.Revoke(ctx, subject)
		Expect(err).To(MatchError(ContainSubstring(`malformed serial "NOTHEX"`)))
		Expect(revoked).To(BeTrue())
		Expect(myCA.CRLUpdateFailures()).To(BeNumerically("==", 1))
		serials, _ := onCRL()
		Expect(serials).To(ConsistOf(hex(cert)))
	})

	It("revokes nothing when the CRL cannot be written, and names every serial", func() {
		older := generate(myCA, subject)
		newer := renew(older)
		backend.failPut = storage.KeyCRL
		revoked, err := myCA.Revoke(ctx, subject)
		Expect(err).To(MatchError(And(ContainSubstring(hex(older)), ContainSubstring(hex(newer)))))
		Expect(revoked).To(BeFalse())
		Expect(loggedRevocations()).To(BeEmpty())
		Expect(myCA.CRLUpdateFailures()).To(BeNumerically("==", 1))
		serials, _ := onCRL()
		Expect(serials).To(BeEmpty())
	})

	It("logs the superseded certificates it could not retire", func() {
		older := generate(myCA, subject)
		renew(older)
		pending, err := json.Marshal([]pendingEntry{
			{Serial: hex(older), Subject: subject, RevokeAt: time.Now().Add(time.Hour)},
			{Serial: "AB", Subject: "elsewhere.example.com", RevokeAt: time.Now().Add(time.Hour)},
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(store.SaveSuperseded(ctx, pending)).To(Succeed())
		before := myCA.SupersedeFailures()

		backend.failPut = storage.KeyCRL
		Expect(myCA.Revoke(ctx, subject)).Error().To(HaveOccurred())
		Expect(myCA.SupersedeFailures()).To(Equal(before + 1))
		Expect(logs.String()).To(MatchRegexp(
			`level=WARN msg="Revoke: could not retire the superseded certificates .*serials=\[` + hex(older) + `\] `))
	})

	Context("when the stored certificate is not among those listed", func() {
		var listed *x509.Certificate

		BeforeEach(func() { listed = generate(myCA, subject) })

		It("revokes it too, and adds its entry", func() {
			stored := generate(myCA, "elsewhere.example.com")
			_, err := store.PruneInventory(ctx, func(e storage.InventoryEntry) bool { return e.Subject == subject })
			Expect(err).NotTo(HaveOccurred())
			putStored(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stored.Raw}))

			Expect(myCA.Revoke(ctx, subject)).To(BeTrue())
			serials, _ := onCRL()
			Expect(serials).To(ConsistOf(hex(listed), hex(stored)))
			Expect(store.SubjectForSerial(ctx, hex(stored))).To(Equal(subject))
		})

		DescribeTable("revokes it when it is listed under another name, and leaves that entry alone",
			func(act func() error) {
				stored := generate(myCA, "elsewhere.example.com")
				putStored(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stored.Raw}))

				Expect(act()).To(Succeed())
				serials, _ := onCRL()
				Expect(serials).To(ConsistOf(hex(listed), hex(stored)))
				Expect(store.InventoryEntries(ctx)).To(HaveLen(2))
				Expect(store.SubjectForSerial(ctx, hex(stored))).To(Equal("elsewhere.example.com"))
				Expect(logs.String()).NotTo(ContainSubstring("had no inventory entry"))
				Expect(myCA.CRLUpdateFailures()).To(BeZero())
			},
			Entry("through Revoke", func() error { _, err := myCA.Revoke(ctx, subject); return err }),
			Entry("through Clean", func() error { _, err := myCA.Clean(ctx, subject); return err }),
		)

		It("revokes those listed and fails when it cannot be read", func() {
			// It could be a certificate the inventory does not list, so
			// success could leave one valid without anybody knowing.
			backend.failGet = storage.CertKey(subject)
			revoked, err := myCA.Revoke(ctx, subject)
			Expect(err).To(MatchError(ContainSubstring("the certificate stored for " + subject + " could not be read")))
			Expect(revoked).To(BeTrue())
			serials, _ := onCRL()
			Expect(serials).To(ConsistOf(hex(listed)))
		})

		It("does not call the subject unknown when nothing is listed and it cannot be read", func() {
			_, err := store.PruneInventory(ctx, func(storage.InventoryEntry) bool { return false })
			Expect(err).NotTo(HaveOccurred())
			Expect(myCA.Revoke(ctx, subject)).Error().To(MatchError(ca.ErrSubjectUnknown), "precondition")

			backend.failGet = storage.CertKey(subject)
			_, err = myCA.Revoke(ctx, subject)
			Expect(err).To(MatchError(ContainSubstring("could not be read")))
			Expect(err).NotTo(MatchError(ca.ErrSubjectUnknown))
		})

		It("keeps the first failure when another comes with it, and logs that it cannot be read", func() {
			backend.failGet, backend.failPut = storage.CertKey(subject), storage.KeyCRL
			_, err := myCA.Revoke(ctx, subject)
			Expect(err).To(MatchError(ContainSubstring("revoking serial " + hex(listed))))
			Expect(logs.String()).To(MatchRegexp(`level=WARN .*could not be read`))
		})

		DescribeTable("revokes those listed, and says why it passed the stored one over",
			func(arm func(), because string) {
				arm()
				Expect(myCA.Revoke(ctx, subject)).To(BeTrue())
				Expect(logs.String()).To(MatchRegexp(`level=WARN .*` + because))
				serials, _ := onCRL()
				Expect(serials).To(ConsistOf(hex(listed)))
				Expect(store.InventoryEntries(ctx)).To(HaveLen(1))
			},
			Entry("another CA certificate signed it", func() {
				foreign := generate(newCA(storage.New(GinkgoT().TempDir())), subject)
				putStored(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: foreign.Raw}))
			}, "was not signed by the CA certificate"),
			Entry("it is not a certificate", func() { putStored([]byte("not a certificate\n")) },
				"cannot be parsed"),
		)
	})

	Context("when the inventory cannot list the subject", func() {
		var older, newer *x509.Certificate
		var sql *noListingBackend

		BeforeEach(func() {
			sql = &noListingBackend{SQLBackend: openSQLite()}
			store = storage.NewWithBackend(sql, filepath.Join(dir, "private"))
			myCA = newCA(store)
			older = generate(myCA, subject)
			newer = renew(older)
			sql.fail = true
		})

		It("still revokes the newest, and fails", func() {
			revoked, err := myCA.Revoke(ctx, subject)
			Expect(err).To(MatchError(ContainSubstring("listing the certificates for subject " + subject)))
			Expect(revoked).To(BeTrue())
			Expect(myCA.CRLUpdateFailures()).To(BeNumerically("==", 1))
			serials, _ := onCRL()
			Expect(serials).To(ConsistOf(hex(newer)))

			sql.fail = false
			Expect(myCA.Revoke(ctx, subject)).To(BeTrue(), "repeating it finishes the job")
			serials, _ = onCRL()
			Expect(serials).To(ConsistOf(hex(older), hex(newer)))
		})

		It("still revokes the stored certificate when it is not the newest", func() {
			// As when a managed certificate's rollback has restored the one its
			// replacement displaced.
			putStored(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: older.Raw}))
			before, err := store.InventoryEntries(ctx)
			Expect(err).NotTo(HaveOccurred())

			_, err = myCA.Revoke(ctx, subject)
			Expect(err).To(MatchError(ContainSubstring("listing the certificates")))
			serials, _ := onCRL()
			Expect(serials).To(ConsistOf(hex(older), hex(newer)))
			Expect(store.InventoryEntries(ctx)).To(Equal(before))
		})

		It("does not revoke a stored certificate that the CA certificate did not sign", func() {
			foreign := generate(newCA(storage.New(GinkgoT().TempDir())), subject)
			putStored(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: foreign.Raw}))
			_, err := myCA.Revoke(ctx, subject)
			Expect(err).To(MatchError(ContainSubstring("listing the certificates")))
			serials, _ := onCRL()
			Expect(serials).To(ConsistOf(hex(newer)))
		})

		It("keeps the certificate a clean would have deleted", func() {
			outcome, err := myCA.Clean(ctx, subject)
			Expect(err).To(MatchError(ContainSubstring("listing the certificates for subject " + subject)))
			Expect(myCA.CleanFailures()).To(HaveKeyWithValue(ca.CleanStepRevoke, BeEquivalentTo(1)))
			Expect(outcome).To(Equal(ca.CleanOutcome{Revoked: true}))
			Expect(store.HasCert(ctx, subject)).To(BeTrue())
		})
	})

	// The cleanup removes an entry and its serial from the CRL together. A
	// serial put back afterwards would stay on the CRL for good.
	Context("when another replica's expiry cleanup removes an entry it has listed", func() {
		var cert *x509.Certificate
		yesterday := time.Now().Add(-24 * time.Hour)

		BeforeEach(func() {
			sql := &noListingBackend{SQLBackend: openSQLite()}
			store = storage.NewWithBackend(sql, filepath.Join(dir, "private"))
			myCA = newCA(store)
			replica := newCA(storage.NewWithBackend(openSQLite(), filepath.Join(dir, "private")))
			cert = generate(myCA, subject)
			// The inventory now says that every certificate has expired.
			_, err := store.PruneInventory(ctx, func(storage.InventoryEntry) bool { return false })
			Expect(err).NotTo(HaveOccurred())
			sql.listed = func() {
				Expect(replica.CleanupExpiredCerts(ctx, 0)).To(Equal(1), "precondition: it removed the entry")
			}
		})

		It("does not put the newest back on the CRL", func() {
			list("C1", subject, yesterday)
			Expect(myCA.Revoke(ctx, subject)).Error().To(MatchError(ca.ErrSubjectUnknown))
			serials, _ := onCRL()
			Expect(serials).To(BeEmpty())
		})

		It("does not put the stored certificate on the CRL without an entry", func() {
			list(hex(cert), subject, yesterday)
			list("C2", subject, time.Now().Add(time.Hour))
			Expect(myCA.Revoke(ctx, subject)).To(BeTrue())
			serials, _ := onCRL()
			Expect(serials).To(ContainElement("C2"))
			for _, serial := range serials {
				Expect(store.SerialExists(ctx, serial)).To(BeTrue(), serial)
			}
		})
	})

	It("revokes the stored certificate without appending to an inventory that fails verification", func() {
		// Appending would recompute the MAC over the altered file.
		cert := generate(myCA, subject)
		inventory := storage.New(dir).InventoryPath()
		Expect(os.WriteFile(inventory, nil, 0o600)).To(Succeed())

		outcome, err := myCA.Clean(ctx, subject)
		Expect(err).To(MatchError(storage.ErrInventoryTampered))
		Expect(outcome).To(Equal(ca.CleanOutcome{Revoked: true}))
		Expect(os.ReadFile(inventory)).To(BeEmpty())
		Expect(store.HasCert(ctx, subject)).To(BeTrue())
		serials, _ := onCRL()
		Expect(serials).To(ConsistOf(hex(cert)))
	})

	Describe("the operations that replace a certificate", func() {
		// They revoke the one they replace. Another the subject holds may be in
		// use elsewhere, and nobody asked for it to be revoked.
		It("a renewal revokes only the certificate it replaced", func() {
			first := generate(myCA, subject)
			second := renew(first)
			myCA.RevokeOnAutoRenew = true
			renew(second)
			serials, _ := onCRL()
			Expect(serials).To(ConsistOf(hex(second)))
		})

		It("generate --force revokes only the certificate it replaced", func() {
			first := generate(myCA, subject)
			second := renew(first)
			res, err := myCA.GenerateWithOptions(ctx, subject, ca.GenerateOptions{ReplaceExisting: true})
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Replaced).To(BeTrue())
			serials, _ := onCRL()
			Expect(serials).To(ConsistOf(hex(second)))
		})
	})
})
