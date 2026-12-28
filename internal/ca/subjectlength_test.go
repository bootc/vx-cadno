// Copyright (C) 2026 Trevor Vaughan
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
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

var _ = Describe("The certname length limit", func() {
	var (
		ctx   = context.Background()
		store *storage.StorageService
		myCA  *ca.CA

		longest = strings.Repeat("a", 247)
		tooLong = strings.Repeat("a", 248)
	)

	BeforeEach(func() {
		tmpDir, err := os.MkdirTemp("", "vx-cadno-subjectlength-test")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(os.RemoveAll, tmpDir)

		store = storage.New(tmpDir)
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(myCA.Init(ctx)).To(Succeed())
	})

	csrFor := func(subject string) []byte {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		return csrPEM
	}

	// certFor signs a certificate for subject with the CA key directly, as
	// software without the limit would have.
	certFor := func(subject string, notBefore, notAfter time.Time) []byte {
		GinkgoHelper()
		block, _ := pem.Decode(csrFor(subject))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(0x4242),
			Subject:      csr.Subject,
			NotBefore:    notBefore,
			NotAfter:     notAfter,
		}, myCA.CACert, csr.PublicKey, myCA.CAKey)
		Expect(err).NotTo(HaveOccurred())
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}

	DescribeTable("accepts for issuance",
		func(subject string) { Expect(ca.ValidateNewSubject(subject)).To(Succeed()) },
		// OpenVox Server's acceptance tests enrol a name of this length.
		Entry("73 bytes", strings.Repeat("a", 73)),
		Entry("247 bytes", strings.Repeat("a", 247)),
	)

	It("refuses 248 bytes for issuance, without repeating the name", func() {
		err := ca.ValidateNewSubject(tooLong)
		Expect(err).To(MatchError(ca.ErrSubjectTooLong))
		Expect(err.Error()).NotTo(ContainSubstring("aaaa"))
		Expect(ca.ValidateSubject(tooLong)).To(Succeed(), "lookups take no limit")
	})

	It("states the limit it enforces in the API's message", func() {
		Expect(ca.SubjectTooLongMessage).To(ContainSubstring("%d bytes", ca.MaxSubjectLength))
	})

	It("reports a long name ending in '.' as it does a short one", func() {
		Expect(ca.ValidateNewSubject(tooLong + ".")).To(MatchError(ca.ErrSubjectFormat))
	})

	It("stores and signs a request for 247 bytes on the filesystem backend", func() {
		_, err := myCA.SaveRequest(ctx, longest, csrFor(longest))
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.Sign(ctx, longest)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.HasCert(ctx, longest)).To(BeTrue())
	})

	// Ties the limit to PrivateKeyPath: a longer suffix there makes the key of
	// a 247-byte name unstorable.
	It("generates for 247 bytes with the key kept in the store", func() {
		_, err := myCA.Generate(ctx, longest, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.PrivateKeyPath(longest)).To(BeARegularFile())
	})

	It("refuses to generate for 248 bytes and stores nothing", func() {
		_, err := myCA.Generate(ctx, tooLong, nil)
		Expect(err).To(MatchError(ca.ErrSubjectTooLong))
		Expect(store.HasCert(ctx, tooLong)).To(BeFalse())
	})

	It("refuses a submitted request for 248 bytes and stores nothing", func() {
		_, err := myCA.SaveRequest(ctx, tooLong, csrFor(tooLong))
		Expect(err).To(MatchError(ca.ErrSubjectTooLong))
		Expect(store.HasCSR(ctx, tooLong)).To(BeFalse())
	})

	DescribeTable("refuses to sign a request stored before the limit",
		func(sign func() error) {
			Expect(store.SaveCSR(ctx, tooLong, csrFor(tooLong))).To(Succeed())
			Expect(sign()).To(Succeed())
			Expect(store.HasCert(ctx, tooLong)).To(BeFalse())
		},
		Entry("by hand", func() error {
			_, err := myCA.Sign(ctx, tooLong)
			Expect(err).To(MatchError(ca.ErrSubjectTooLong))
			return nil
		}),
		Entry("with a TTL", func() error {
			_, err := myCA.SignWithTTL(ctx, tooLong, time.Hour)
			Expect(err).To(MatchError(ca.ErrSubjectTooLong))
			return nil
		}),
		Entry("in bulk", func() error {
			result, err := myCA.SignAll(ctx)
			Expect(result.SigningErrors).To(Equal([]string{tooLong}))
			return err
		}),
	)

	It("refuses a managed certificate for 248 bytes", func() {
		spec := ca.CertSpec{Subject: tooLong, DNSNames: []string{"node.example"}}
		Expect(spec.Validate()).To(MatchError(ca.ErrSubjectTooLong))
	})

	It("refuses to import a certificate for 248 bytes and stores nothing", func() {
		_, err := myCA.ImportCertificate(ctx, tooLong,
			certFor(tooLong, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)))
		Expect(err).To(MatchError(ca.ErrSubjectTooLong))
		Expect(err).To(MatchError(ca.ErrImportInvalid))
		Expect(store.HasCert(ctx, tooLong)).To(BeFalse())
	})

	// 251 bytes is the longest a certificate could be stored under on the
	// filesystem backend; the SQL, etcd and Redis backends may hold longer.
	Context("with a certificate already issued for a longer name", func() {
		issued := strings.Repeat("b", 251)

		BeforeEach(func() {
			notBefore := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
			notAfter := notBefore.Add(365 * 24 * time.Hour)
			Expect(store.SaveCert(ctx, issued, certFor(issued, notBefore, notAfter))).To(Succeed())
			Expect(store.AppendInventory(ctx,
				storage.FormatInventoryLine("4242", notBefore, notAfter, issued))).To(Succeed())
		})

		It("renews it", func() {
			_, err := myCA.RenewStored(ctx, issued, nil)
			Expect(err).NotTo(HaveOccurred())
		})

		It("revokes and cleans it", func() {
			Expect(myCA.Revoke(ctx, issued)).Error().NotTo(HaveOccurred())
			outcome, err := myCA.Clean(ctx, issued)
			Expect(err).NotTo(HaveOccurred())
			Expect(outcome.Deleted).To(BeTrue())
		})

		It("is not reported as a name ending in '.' or '-'", func() {
			Expect(store.SaveCSR(ctx, tooLong, csrFor(tooLong))).To(Succeed())
			logs := captureWarnings()
			myCA.WarnUnissuableSubjects(ctx)
			Expect(logs.String()).To(BeEmpty())
		})
	})
})
