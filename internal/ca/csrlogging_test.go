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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"log/slog"
	"os"
	"strings"
	"unicode/utf8"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// captureWarnings sends WARN and above into the returned buffer until the spec
// ends.
func captureWarnings() *bytes.Buffer {
	logged := &bytes.Buffer{}
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	DeferCleanup(slog.SetDefault, orig)
	return logged
}

// The submission route is unauthenticated and takes a 1 MiB body, so neither
// the number nor the size of what one request logs may follow from it.
var _ = Describe("What a submitted CSR can put in the log", func() {
	const subject = "n1.example.com"

	var (
		ctx    = context.Background()
		store  *storage.StorageService
		myCA   *ca.CA
		logged *bytes.Buffer
	)

	BeforeEach(func() {
		tmpDir, err := os.MkdirTemp("", "vx-cadno-csrlogging-test")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(os.RemoveAll, tmpDir)

		store = storage.New(tmpDir)
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		myCA = ca.New(store, ca.AutosignConfig{Mode: "true"}, "puppet.test")
		Expect(myCA.Init(ctx)).To(Succeed())

		logged = captureWarnings()
	})

	csrFor := func(cn string, exts ...pkix.Extension) []byte {
		GinkgoHelper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:         pkix.Name{CommonName: cn},
			ExtraExtensions: exts,
		}, key)
		Expect(err).NotTo(HaveOccurred())
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}

	ext := func(oid ...int) pkix.Extension {
		return pkix.Extension{Id: oid, Value: []byte{0x0c, 0x04, 't', 'r', 'u', 'e'}}
	}
	authExt := func(arcs ...int) pkix.Extension {
		return ext(append([]int{1, 3, 6, 1, 4, 1, 34380, 1, 3}, arcs...)...)
	}

	// submitAndCheckStripped autosigns csrPEM and asserts that no
	// authorisation extension reached the certificate.
	submitAndCheckStripped := func(csrPEM []byte) {
		GinkgoHelper()
		signed, err := myCA.SaveRequest(ctx, subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())
		Expect(signed).To(BeTrue())
		certPEM, err := store.GetCert(ctx, subject)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(certPEM)
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		for _, e := range cert.Extensions {
			Expect(ca.IsAuthOID(e.Id)).To(BeFalse(), e.Id.String())
		}
	}

	It("names the OID of a single pp_cli_auth request, and no other extension's", func() {
		ppUUID := ext(1, 3, 6, 1, 4, 1, 34380, 1, 1, 1)
		submitAndCheckStripped(csrFor(subject, ppUUID, authExt(39)))
		Expect(strings.Count(logged.String(), "\n")).To(Equal(1))
		Expect(logged.String()).To(ContainSubstring("will be stripped"))
		Expect(logged.String()).To(ContainSubstring("subject=" + subject))
		Expect(logged.String()).To(ContainSubstring("oids=[1.3.6.1.4.1.34380.1.3.39] stripped=1"))
	})

	It("writes one record of bounded size for thousands of authorisation extensions", func() {
		var exts []pkix.Extension
		for i := range 3000 {
			exts = append(exts, authExt(i))
		}
		submitAndCheckStripped(csrFor(subject, exts...))

		Expect(strings.Count(logged.String(), "\n")).To(Equal(1))
		Expect(logged.String()).To(ContainSubstring("stripped=3000"))
		Expect(logged.String()).To(ContainSubstring(".1.3.15]"))
		Expect(logged.String()).NotTo(ContainSubstring(".1.3.16"))
		Expect(logged.Len()).To(BeNumerically("<", 1024))
	})

	It("cuts short an authorisation OID too long to log whole", func() {
		arcs := make([]int, 20000)
		submitAndCheckStripped(csrFor(subject, authExt(arcs...)))

		// 32 arcs: the nine of the authorisation arc and 23 more.
		Expect(logged.String()).To(ContainSubstring("34380.1.3" + strings.Repeat(".0", 23) + "..."))
		Expect(logged.Len()).To(BeNumerically("<", 1024))
	})

	// The two refusals below reach the log through the HTTP layer, which
	// records the returned error.
	It("cuts short a mismatched Common Name in the refusal", func() {
		_, err := myCA.SaveRequest(ctx, subject, csrFor(strings.Repeat("a", 100_000)))
		Expect(err).To(MatchError(ContainSubstring("does not match requested key " + subject)))
		Expect(err).To(MatchError(ContainSubstring(" " + strings.Repeat("a", 256) + "...(truncated) ")))
		Expect(len(err.Error())).To(BeNumerically("<", 512))
	})

	It("does not slice a multi-byte character when it cuts a Common Name short", func() {
		// Each "é" is two bytes and starts at an odd offset, so byte 256 falls
		// inside one.
		_, err := myCA.SaveRequest(ctx, subject, csrFor("a"+strings.Repeat("é", 1000)))
		Expect(err).To(MatchError(ContainSubstring(" a" + strings.Repeat("é", 127) + "...(truncated) ")))
		Expect(utf8.ValidString(err.Error())).To(BeTrue())
	})

	It("cuts short what a parse error quotes from the request", func() {
		// A subjectAltName holding one URI crypto/x509 cannot parse.
		san, err := asn1.Marshal([]asn1.RawValue{{
			Class: asn1.ClassContextSpecific, Tag: 6,
			Bytes: []byte("%zz" + strings.Repeat("a", 100_000)),
		}})
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(ctx, subject,
			csrFor(subject, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}))
		Expect(err).To(MatchError(ContainSubstring("failed to parse CSR for " + subject)))
		Expect(err).To(MatchError(ContainSubstring("cannot parse URI")))
		Expect(err).To(MatchError(HaveSuffix("...(truncated)")))
		Expect(len(err.Error())).To(BeNumerically("<", 512))
	})
})
