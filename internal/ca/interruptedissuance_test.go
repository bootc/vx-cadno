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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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

var errStorageGone = errors.New("simulated: storage does not answer")

// interruptedBackend fails, or stops answering, at one chosen write.
type interruptedBackend struct {
	*storage.SQLBackend
	// onAppend and onSaveCert run once, before the next inventory write and the
	// next write of a certificate. The write fails with what they return.
	onAppend, onSaveCert func(context.Context) error
	// onProject runs in place of the next write of an entry's display details.
	onProject func(context.Context) error
	// gone makes every write fail, as when storage stopped answering and what
	// time the operation had is spent.
	gone bool
	// failDeletes makes only deletes fail.
	failDeletes bool
	// failInventoryRead and failCRLRead make those reads fail. SerialExists
	// reads the inventory another way, which keeps working.
	failInventoryRead, failCRLRead bool
}

func (b *interruptedBackend) EntriesWithHead(ctx context.Context) ([]storage.InventoryEntry, []byte, bool, error) {
	if b.failInventoryRead {
		return nil, nil, false, errStorageGone
	}
	return b.SQLBackend.EntriesWithHead(ctx)
}

func (b *interruptedBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if b.failCRLRead && key == storage.KeyCRL {
		return nil, errStorageGone
	}
	return b.SQLBackend.Get(ctx, key)
}

func (b *interruptedBackend) before(ctx context.Context, hook *func(context.Context) error) error {
	if h := *hook; h != nil {
		*hook = nil
		if err := h(ctx); err != nil {
			return err
		}
	}
	if b.gone {
		return errStorageGone
	}
	return nil
}

func (b *interruptedBackend) AppendEntry(ctx context.Context, rec storage.CertRecord, newHead func([]byte) []byte) error {
	if err := b.before(ctx, &b.onAppend); err != nil {
		return err
	}
	return b.SQLBackend.AppendEntry(ctx, rec, newHead)
}

func (b *interruptedBackend) Put(ctx context.Context, key string, data []byte, kind storage.BlobKind) error {
	var none func(context.Context) error
	hook := &none
	if strings.HasPrefix(key, storage.CertKey("")) {
		hook = &b.onSaveCert
	}
	if err := b.before(ctx, hook); err != nil {
		return err
	}
	return b.SQLBackend.Put(ctx, key, data, kind)
}

func (b *interruptedBackend) SetProjection(ctx context.Context, serial string, proj storage.CertProjection) error {
	if h := b.onProject; h != nil {
		b.onProject = nil
		return h(ctx)
	}
	return b.SQLBackend.SetProjection(ctx, serial, proj)
}

func (b *interruptedBackend) Delete(ctx context.Context, key string) error {
	if b.gone || b.failDeletes {
		return errStorageGone
	}
	return b.SQLBackend.Delete(ctx, key)
}

var _ = Describe("An issuance that is interrupted (#921)", func() {
	const subject = "node1.example.com"

	var (
		ctx        context.Context
		backend    *interruptedBackend
		store      *storage.StorageService
		myCA       *ca.CA
		privateDir string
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
	// stored returns the serial of the certificate stored for subject, or "".
	stored := func() string {
		GinkgoHelper()
		held, err := store.CertExists(ctx, subject)
		Expect(err).NotTo(HaveOccurred())
		if !held {
			return ""
		}
		certPEM, err := store.GetCert(ctx, subject)
		Expect(err).NotTo(HaveOccurred())
		return hex(parse(certPEM))
	}
	listed := func() []string {
		GinkgoHelper()
		entries, err := backend.Entries(ctx)
		Expect(err).NotTo(HaveOccurred())
		serials := []string{}
		for _, e := range entries {
			serials = append(serials, e.Serial)
		}
		return serials
	}
	mintFor := func(serial int64, name string, notBefore, notAfter time.Time) []byte {
		GinkgoHelper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: notBefore, NotAfter: notAfter, DNSNames: []string{name, subject}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, myCA.CACert, myCA.CAKey.Public(), myCA.CAKey)
		Expect(err).NotTo(HaveOccurred())
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	mint := func(serial int64, name string) []byte {
		GinkgoHelper()
		return mintFor(serial, name, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0))
	}
	newCSR := func() []byte {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		return csrPEM
	}
	// queue leaves a request pending for subject, which generate and a renewal
	// with a CSR both remove.
	queue := func() {
		GinkgoHelper()
		Expect(store.SaveCSR(ctx, subject, newCSR())).To(Succeed())
	}
	// first gives subject the certificate that a renewal then replaces.
	first := func() *x509.Certificate {
		GinkgoHelper()
		res, err := myCA.GenerateWithOptions(ctx, subject, ca.GenerateOptions{})
		Expect(err).NotTo(HaveOccurred())
		return parse(res.CertificatePEM)
	}

	// operation is one way of issuing or importing a certificate. prepare
	// returns the call to interrupt, which can be repeated, and the serial of
	// the certificate that subject holds before it.
	type operation struct {
		prepare func() (call func(context.Context) ([]byte, error), before string)
	}
	sign := operation{func() (func(context.Context) ([]byte, error), string) {
		_, err := myCA.SaveRequest(ctx, subject, newCSR())
		Expect(err).NotTo(HaveOccurred())
		return func(ctx context.Context) ([]byte, error) { return myCA.Sign(ctx, subject) }, ""
	}}
	generate := operation{func() (func(context.Context) ([]byte, error), string) {
		queue()
		return func(ctx context.Context) ([]byte, error) {
			res, err := myCA.Generate(ctx, subject, nil)
			if err != nil {
				return nil, err
			}
			return res.CertificatePEM, nil
		}, ""
	}}
	renew := operation{func() (func(context.Context) ([]byte, error), string) {
		old, csrPEM := first(), newCSR()
		queue()
		return func(ctx context.Context) ([]byte, error) { return myCA.Renew(ctx, subject, csrPEM, old) }, hex(old)
	}}
	autoRenew := operation{func() (func(context.Context) ([]byte, error), string) {
		old := first()
		return func(ctx context.Context) ([]byte, error) { return myCA.AutoRenew(ctx, old) }, hex(old)
	}}
	renewStored := operation{func() (func(context.Context) ([]byte, error), string) {
		old, csrPEM := first(), newCSR()
		queue()
		return func(ctx context.Context) ([]byte, error) { return myCA.RenewStored(ctx, subject, csrPEM) }, hex(old)
	}}
	importing := operation{func() (func(context.Context) ([]byte, error), string) {
		certPEM := mint(0xABCDEF, subject)
		return func(ctx context.Context) ([]byte, error) {
			res, err := myCA.ImportCertificate(ctx, subject, certPEM)
			if err != nil {
				return nil, err
			}
			Expect(res.Imported).To(BeTrue(), "an import that had not finished must not read as already done")
			return certPEM, nil
		}, ""
	}}

	BeforeEach(func() {
		ctx = context.Background()
		dir := GinkgoT().TempDir()
		inner, err := storage.NewSQLBackend(storage.SQLConfig{
			Dialect: storage.SQLitePure, DSN: "file:" + filepath.Join(dir, "ca.db"),
		})
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(inner.Close)
		Expect(inner.EnsureReady(ctx)).To(Succeed())
		backend = &interruptedBackend{SQLBackend: inner}
		privateDir = filepath.Join(dir, "private")
		store = storage.NewWithBackend(backend, privateDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		myCA.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		Expect(myCA.Init(ctx)).To(Succeed())
	})

	DescribeTable("leaves what was stored alone when the inventory cannot be written",
		func(op operation, staysGone bool) {
			call, before := op.prepare()
			entries := listed()
			attempts := 0
			var refuse func(context.Context) error
			refuse = func(context.Context) error {
				attempts++
				backend.gone = staysGone
				if attempts == 1 && !staysGone {
					backend.onAppend = refuse // it is tried twice (#906)
				}
				return errStorageGone
			}
			backend.onAppend = refuse

			_, err := call(ctx)
			Expect(attempts).To(BeNumerically(">", 0), "the inventory write must be what fails")
			Expect(err).To(MatchError(errStorageGone))
			backend.gone = false
			Expect(stored()).To(Equal(before),
				"no certificate may be stored that the inventory does not list, nor the previous one lost")
			Expect(listed()).To(Equal(entries))

			By("trying again once storage answers")
			certPEM, err := call(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(stored()).To(Equal(hex(parse(certPEM))))
			Expect(listed()).To(Equal(append(entries, stored())))
		},
		Entry("sign, storage gone", sign, true),
		Entry("sign, only that write refused", sign, false),
		Entry("generate, storage gone", generate, true),
		Entry("generate, only that write refused", generate, false),
		Entry("renew, storage gone", renew, true),
		Entry("renew, only that write refused", renew, false),
		Entry("auto-renew, storage gone", autoRenew, true),
		Entry("auto-renew, only that write refused", autoRenew, false),
		Entry("renew by an operator, storage gone", renewStored, true),
		Entry("renew by an operator, only that write refused", renewStored, false),
		Entry("import, storage gone", importing, true),
		Entry("import, only that write refused", importing, false),
	)

	DescribeTable("has the certificate in the inventory when it cannot be stored",
		func(op operation) {
			call, before := op.prepare()
			entries := listed()
			backend.onSaveCert = func(context.Context) error {
				backend.gone = true
				return errStorageGone
			}

			_, err := call(ctx)
			Expect(err).To(MatchError(errStorageGone))
			backend.gone = false
			Expect(stored()).To(Equal(before))
			after := listed()
			Expect(after).To(HaveLen(len(entries) + 1))
			Expect(err).To(MatchError(ContainSubstring(after[len(after)-1])),
				"the error names the serial that is left in the inventory")

			By("trying again once storage answers")
			certPEM, err := call(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(stored()).To(Equal(hex(parse(certPEM))))
			Expect(listed()).To(ContainElement(stored()))
		},
		Entry("sign", sign),
		Entry("generate", generate),
		Entry("renew", renew),
		Entry("auto-renew", autoRenew),
		Entry("renew by an operator", renewStored),
		Entry("import", importing),
	)

	// Only that write fails, so a renewal that went on to retire the certificate
	// it replaces would succeed at it.
	DescribeTable("leaves the certificate in use valid when its replacement cannot be stored",
		func(op operation) {
			call, before := op.prepare()
			backend.onSaveCert = func(context.Context) error { return errStorageGone }
			Expect(call(ctx)).Error().To(MatchError(errStorageGone))
			Expect(stored()).To(Equal(before))
			inUse, ok := new(big.Int).SetString(before, 16)
			Expect(ok).To(BeTrue())
			Expect(myCA.IsRevokedSerial(ctx, inUse)).To(BeFalse())
		},
		Entry("renew", renew),
		Entry("auto-renew", autoRenew),
		Entry("renew by an operator", renewStored),
	)

	Context("when a renewal was recorded and could not be stored", func() {
		var (
			old         *x509.Certificate
			csrPEM      []byte
			undelivered *big.Int
		)

		BeforeEach(func() {
			old, csrPEM = first(), newCSR()
			backend.onSaveCert = func(context.Context) error { return errStorageGone }
			Expect(myCA.Renew(ctx, subject, csrPEM, old)).Error().To(MatchError(errStorageGone))
			serials := listed()
			Expect(serials).To(HaveLen(2))
			undelivered, _ = new(big.Int).SetString(serials[1], 16)
			Expect(stored()).To(Equal(hex(old)), "precondition: the old certificate is still the one in use")
			Expect(myCA.IsRevokedSerial(ctx, old.SerialNumber)).To(BeFalse(), "precondition")
		})

		It("retires the certificate it replaces when it is tried again", func() {
			certPEM, err := myCA.Renew(ctx, subject, csrPEM, old)
			Expect(err).NotTo(HaveOccurred())
			Expect(stored()).To(Equal(hex(parse(certPEM))))
			Expect(myCA.IsRevokedSerial(ctx, old.SerialNumber)).To(BeTrue())
			Expect(myCA.IsRevokedSerial(ctx, undelivered)).To(BeTrue())
			Expect(myCA.IsRevokedSerial(ctx, parse(certPEM).SerialNumber)).To(BeFalse())
		})

		It("has both certificates revoked when the name is revoked", func() {
			// SECURITY: the newest entry is not the certificate in use, so
			// revoking only that one would leave the name with access.
			// NIST 800-53: IA-5(2) (PKI-Based Authentication)
			Expect(myCA.Revoke(ctx, subject)).To(BeTrue())
			Expect(myCA.IsRevokedSerial(ctx, old.SerialNumber)).To(BeTrue(), "the certificate in use")
			Expect(myCA.IsRevokedSerial(ctx, undelivered)).To(BeTrue(), "the one nobody received")
		})
	})

	DescribeTable("finishes when the client goes away after the signature",
		func(op operation) {
			call, before := op.prepare()
			clientCtx, disconnect := context.WithDeadline(ctx, time.Now().Add(45*time.Second))
			defer disconnect()
			want, _ := clientCtx.Deadline()
			var got time.Time
			backend.onAppend = func(ctx context.Context) error {
				disconnect()
				got, _ = ctx.Deadline()
				return nil
			}

			certPEM, err := call(clientCtx)
			Expect(err).NotTo(HaveOccurred())
			Expect(clientCtx.Err()).To(MatchError(context.Canceled), "the client must have gone during the call")
			Expect(got).To(BeTemporally("==", want), "the work must keep the deadline it had")
			Expect(stored()).To(Equal(hex(parse(certPEM))))
			Expect(listed()).To(ContainElement(stored()))

			pending, err := store.CSRExists(ctx, subject)
			Expect(err).NotTo(HaveOccurred())
			Expect(pending).To(BeFalse(), "the request that was signed must not stay pending")
			if before != "" {
				n, _ := new(big.Int).SetString(before, 16)
				Expect(myCA.IsRevokedSerial(ctx, n)).To(BeTrue(), "the replaced certificate must be retired")
			}
		},
		Entry("sign", sign),
		Entry("generate", generate),
		Entry("renew", renew),
		Entry("auto-renew", autoRenew),
		Entry("renew by an operator", renewStored),
		Entry("import", importing),
	)

	DescribeTable("finishes when the entry's display details cannot be written in time",
		func(op operation) {
			call, before := op.prepare()
			reached := false
			backend.onProject = func(ctx context.Context) error {
				reached = true
				deadline, ok := ctx.Deadline()
				Expect(ok).To(BeTrue())
				Expect(time.Until(deadline)).To(BeNumerically("<", ca.LockTimeout/4),
					"a stalled write must leave time to retire the replaced certificate")
				return context.DeadlineExceeded
			}

			certPEM, err := call(ctx)
			Expect(reached).To(BeTrue())
			Expect(err).NotTo(HaveOccurred())
			Expect(stored()).To(Equal(hex(parse(certPEM))))
			Expect(listed()).To(ContainElement(stored()))
			if before != "" {
				n, _ := new(big.Int).SetString(before, 16)
				Expect(myCA.IsRevokedSerial(ctx, n)).To(BeTrue(), "the replaced certificate must be retired")
			}
		},
		Entry("sign", sign),
		Entry("generate", generate),
		Entry("renew", renew),
		Entry("auto-renew", autoRenew),
		Entry("renew by an operator", renewStored),
		Entry("import", importing),
	)

	It("logs an authorisation grant that was recorded and could not be stored", func() {
		// SECURITY: the inventory then lists an administrator certificate, so
		// the audit record must not depend on the last write (NIST 800-53: AU-2).
		var buf bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		DeferCleanup(func() { slog.SetDefault(orig) })
		grants := func() int { return strings.Count(buf.String(), "auth_grant_issued") }
		fail := func(context.Context) error { return errStorageGone }

		mint := func() error {
			_, err := myCA.GenerateWithOptions(ctx, subject, ca.GenerateOptions{AuthGrants: []ca.AuthGrant{ca.PpCliAuth()}})
			return err
		}
		backend.onSaveCert = fail
		Expect(mint()).To(MatchError(errStorageGone))
		Expect(listed()).To(HaveLen(1))
		Expect(grants()).To(Equal(1), "a new certificate")

		Expect(mint()).To(Succeed())
		Expect(grants()).To(Equal(2))
		backend.onSaveCert = fail
		_, err := myCA.RenewStored(ctx, subject, nil)
		Expect(err).To(MatchError(errStorageGone))
		Expect(listed()).To(HaveLen(3))
		Expect(grants()).To(Equal(3), "a renewed one")
	})

	It("issues nothing when the private key cannot be saved", func() {
		// A file where the directory belongs, since root ignores permissions.
		Expect(os.RemoveAll(privateDir)).To(Succeed())
		Expect(os.WriteFile(privateDir, nil, 0o600)).To(Succeed())
		var buf bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		DeferCleanup(func() { slog.SetDefault(orig) })
		// So a certificate that had been stored first could not be removed.
		backend.failDeletes = true

		_, err := myCA.GenerateWithOptions(ctx, subject, ca.GenerateOptions{
			AuthGrants: []ca.AuthGrant{ca.PpCliAuth()}, RetainPrivateKeyInStorage: true,
		})
		Expect(err).To(MatchError(ContainSubstring("failed to save private key")))
		Expect(stored()).To(BeEmpty())
		Expect(listed()).To(BeEmpty())
		Expect(buf.String()).NotTo(ContainSubstring("authorisation extension"),
			"a grant that was never signed must not be on record")
	})

	Context("when an import finds its serial in the inventory and nothing stored", func() {
		var certPEM []byte

		// interrupt makes the import fail after its entry is written.
		interrupt := func() {
			GinkgoHelper()
			backend.onSaveCert = func(context.Context) error { return errStorageGone }
			_, err := myCA.ImportCertificate(ctx, subject, certPEM)
			Expect(err).To(MatchError(ContainSubstring("import it again to finish")))
			Expect(listed()).To(HaveLen(1))
		}

		BeforeEach(func() { certPEM = mint(0xABCDEF, subject) })

		It("finishes the import without a second entry", func() {
			interrupt()
			res, err := myCA.ImportCertificate(ctx, subject, certPEM)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Imported).To(BeTrue())
			Expect(stored()).To(Equal("ABCDEF"))
			Expect(listed()).To(Equal([]string{"ABCDEF"}))
		})

		It("refuses one that was cleaned, even by another replica", func() {
			_, err := myCA.ImportCertificate(ctx, subject, certPEM)
			Expect(err).NotTo(HaveOccurred())
			other := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
			Expect(other.Init(ctx)).To(Succeed())
			_, err = other.Clean(ctx, subject)
			Expect(err).NotTo(HaveOccurred())

			_, err = myCA.ImportCertificate(ctx, subject, certPEM)
			Expect(err).To(MatchError(ca.ErrSerialExists))
			Expect(stored()).To(BeEmpty())
		})

		It("refuses it under another of the certificate's names", func() {
			certPEM = mint(0xABCDEF, "node2.example.com")
			interrupt()
			_, err := myCA.ImportCertificate(ctx, "node2.example.com", certPEM)
			Expect(err).To(MatchError(ca.ErrSerialExists))
		})

		DescribeTable("refuses another certificate with the same serial and name",
			func(notBefore, notAfter time.Duration) {
				held := parse(certPEM)
				interrupt()
				other := mintFor(0xABCDEF, subject, held.NotBefore.Add(notBefore), held.NotAfter.Add(notAfter))
				_, err := myCA.ImportCertificate(ctx, subject, other)
				Expect(err).To(MatchError(ca.ErrSerialExists))
				Expect(stored()).To(BeEmpty())
			},
			Entry("valid from another time", time.Minute, time.Duration(0)),
			Entry("valid until another time", time.Duration(0), time.Minute),
		)

		DescribeTable("imports nothing when it cannot tell",
			func(fail func(*interruptedBackend, bool), says string) {
				interrupt()
				fail(backend, true)
				_, err := myCA.ImportCertificate(ctx, subject, certPEM)
				fail(backend, false)
				Expect(err).To(MatchError(errStorageGone))
				Expect(err).To(MatchError(ContainSubstring(says)))
				Expect(err).NotTo(MatchError(ca.ErrSerialExists))
				Expect(stored()).To(BeEmpty())
			},
			Entry("because the inventory cannot be read",
				func(b *interruptedBackend, on bool) { b.failInventoryRead = on }, "reading the inventory entry for serial"),
			Entry("because the CRL cannot be read",
				func(b *interruptedBackend, on bool) { b.failCRLRead = on }, "checking whether serial"),
		)

		It("refuses it, and overwrites nothing, when what is stored cannot be read", func() {
			interrupt()
			unreadable := []byte("not a certificate")
			Expect(store.SaveCert(ctx, subject, unreadable)).To(Succeed())
			_, err := myCA.ImportCertificate(ctx, subject, certPEM)
			Expect(err).To(MatchError(ca.ErrSerialExists))
			Expect(store.GetCert(ctx, subject)).To(Equal(unreadable))
		})

		It("refuses it once the name holds another certificate", func() {
			interrupt()
			other := first()
			_, err := myCA.ImportCertificate(ctx, subject, certPEM)
			Expect(err).To(MatchError(ca.ErrSerialExists))
			Expect(stored()).To(Equal(hex(other)))
		})
	})

	// retainedKey returns the private key kept for subject.
	retainedKey := func() []byte {
		GinkgoHelper()
		keyPEM, err := os.ReadFile(store.PrivateKeyPath(subject))
		Expect(err).NotTo(HaveOccurred())
		return keyPEM
	}

	It("keeps the key of a certificate in use when generating is refused", func() {
		_, err := myCA.Generate(ctx, subject, nil)
		Expect(err).NotTo(HaveOccurred())
		before := retainedKey()
		_, err = myCA.Generate(ctx, subject, nil)
		Expect(err).To(MatchError(ca.ErrCertExists))
		Expect(retainedKey()).To(Equal(before))
	})

	It("replaces the key an unfinished generate left", func() {
		backend.onSaveCert = func(context.Context) error { return errStorageGone }
		_, err := myCA.Generate(ctx, subject, nil)
		Expect(err).To(MatchError(errStorageGone))
		left := retainedKey()

		res, err := myCA.Generate(ctx, subject, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(retainedKey()).NotTo(Equal(left))
		_, err = tls.X509KeyPair(res.CertificatePEM, retainedKey())
		Expect(err).NotTo(HaveOccurred(), "the key kept must be the certificate's")
	})

	It("adds the missing entry when the certificate being imported is stored without one", func() {
		certPEM := mint(0xABCDEF, subject)
		Expect(store.SaveCert(ctx, subject, certPEM)).To(Succeed())

		res, err := myCA.ImportCertificate(ctx, subject, certPEM)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Imported).To(BeTrue())
		Expect(listed()).To(Equal([]string{"ABCDEF"}))
		Expect(stored()).To(Equal("ABCDEF"))

		res, err = myCA.ImportCertificate(ctx, subject, certPEM)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Imported).To(BeFalse())
		Expect(listed()).To(HaveLen(1))
	})

	// What an interrupted renewal left before #921, and the repair that
	// docs/upgrading.md gives for it.
	It("adds the missing entry for a stored renewal, and revokes nothing", func() {
		old := first()
		certPEM := mint(0xABCDEF, subject)
		renewed := parse(certPEM)
		Expect(store.SaveCert(ctx, subject, certPEM)).To(Succeed())

		res, err := myCA.ImportCertificate(ctx, subject, certPEM)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Imported).To(BeTrue())
		Expect(listed()).To(Equal([]string{hex(old), "ABCDEF"}))
		Expect(stored()).To(Equal("ABCDEF"))
		Expect(myCA.IsRevokedSerial(ctx, old.SerialNumber)).To(BeFalse())
		Expect(myCA.IsRevokedSerial(ctx, renewed.SerialNumber)).To(BeFalse())

		Expect(myCA.Revoke(ctx, subject)).To(BeTrue())
		Expect(myCA.IsRevokedSerial(ctx, old.SerialNumber)).To(BeTrue())
		Expect(myCA.IsRevokedSerial(ctx, renewed.SerialNumber)).To(BeTrue())
	})
})
