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
	"math/big"
	"os"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
)

var _ = Describe("The subject of a certificate signed from a CSR", func() {
	const subject = "n1.example.com"

	var (
		ctx   = context.Background()
		store *storage.StorageService
		myCA  *ca.CA
		oidCN = asn1.ObjectIdentifier{2, 5, 4, 3}
		oidO  = asn1.ObjectIdentifier{2, 5, 4, 10}
		oidOU = asn1.ObjectIdentifier{2, 5, 4, 11}
		oidDC = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
		atv   = func(t asn1.ObjectIdentifier, v string) pkix.AttributeTypeAndValue {
			return pkix.AttributeTypeAndValue{Type: t, Value: v}
		}
		rdn    = func(a ...pkix.AttributeTypeAndValue) pkix.RelativeDistinguishedNameSET { return a }
		tmpDir string
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "vx-cadno-csrsubject-test")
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

	// csrWith builds a CSR whose subject is exactly the given RDNs, in order.
	csrWith := func(rdns ...pkix.RelativeDistinguishedNameSET) []byte {
		GinkgoHelper()
		raw, err := asn1.Marshal(pkix.RDNSequence(rdns))
		Expect(err).NotTo(HaveOccurred())
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		der, err := x509.CreateCertificateRequest(rand.Reader,
			&x509.CertificateRequest{RawSubject: raw}, key)
		Expect(err).NotTo(HaveOccurred())
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}

	parseCert := func(certPEM []byte) *x509.Certificate {
		GinkgoHelper()
		block, _ := pem.Decode(certPEM)
		Expect(block).NotTo(BeNil())
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return cert
	}

	// expectCNOnly asserts the whole encoded subject, so that an attribute
	// pkix.Name does not model cannot slip past a field-by-field check.
	expectCNOnly := func(certPEM []byte) {
		GinkgoHelper()
		Expect(parseCert(certPEM).Subject.Names).To(Equal(
			[]pkix.AttributeTypeAndValue{atv(oidCN, subject)}))
	}

	submit := func(csrPEM []byte) {
		GinkgoHelper()
		_, err := myCA.SaveRequest(ctx, subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())
	}

	DescribeTable("is the CN alone, whatever else the request names",
		func(rdns ...pkix.RelativeDistinguishedNameSET) {
			submit(csrWith(rdns...))
			certPEM, err := myCA.Sign(ctx, subject)
			Expect(err).NotTo(HaveOccurred())
			expectCNOnly(certPEM)
		},
		Entry("a single O and OU",
			rdn(atv(oidO, "system:masters")), rdn(atv(oidOU, "evil")), rdn(atv(oidCN, subject))),
		Entry("several O and OU",
			rdn(atv(oidO, "one")), rdn(atv(oidO, "two")), rdn(atv(oidOU, "three")),
			rdn(atv(oidOU, "four")), rdn(atv(oidCN, subject))),
		Entry("a multi-valued RDN holding the CN",
			rdn(atv(oidCN, subject), atv(oidO, "system:masters"))),
		Entry("an attribute pkix.Name does not model",
			rdn(atv(oidDC, "example")), rdn(atv(oidCN, subject))),
		// crypto/x509 reads the last CN as the name, which is the one validated.
		Entry("an earlier, different CN",
			rdn(atv(oidCN, "admin.example.com")), rdn(atv(oidCN, subject))),
		Entry("the same CN twice", rdn(atv(oidCN, subject)), rdn(atv(oidCN, subject))),
		Entry("an ordinary CN-only request", rdn(atv(oidCN, subject))),
	)

	It("refuses a repeated CN whose last value is not the requested name", func() {
		_, err := myCA.SaveRequest(ctx, subject, csrWith(
			rdn(atv(oidCN, subject)), rdn(atv(oidCN, "admin.example.com"))))
		Expect(err).To(MatchError(ContainSubstring("does not match requested key " + subject)))
		Expect(store.HasCSR(ctx, subject)).To(BeFalse())
	})

	// Submission refuses such a request, but one copied into the store, as the
	// migration guide has operators do, is first read when it is signed.
	It("is the certname, as is the promoted DNS SAN, when a stored request names another", func() {
		Expect(store.SaveCSR(ctx, subject, csrWith(rdn(atv(oidCN, "other.example.com"))))).To(Succeed())
		certPEM, err := myCA.Sign(ctx, subject)
		Expect(err).NotTo(HaveOccurred())
		expectCNOnly(certPEM)
		Expect(parseCert(certPEM).DNSNames).To(Equal([]string{subject}))
	})

	DescribeTable("is the CN alone on every signing path",
		func(sign func() []byte) {
			submit(csrWith(rdn(atv(oidO, "system:masters")), rdn(atv(oidCN, subject))))
			expectCNOnly(sign())
		},
		Entry("with a TTL", func() []byte {
			certPEM, err := myCA.SignWithTTL(ctx, subject, time.Hour)
			Expect(err).NotTo(HaveOccurred())
			return certPEM
		}),
		Entry("in bulk, by name", func() []byte {
			Expect(myCA.SignMultiple(ctx, []string{subject}).Signed).To(Equal([]string{subject}))
			certPEM, err := store.GetCert(ctx, subject)
			Expect(err).NotTo(HaveOccurred())
			return certPEM
		}),
		Entry("in bulk, everything pending", func() []byte {
			result, err := myCA.SignAll(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.Signed).To(Equal([]string{subject}))
			certPEM, err := store.GetCert(ctx, subject)
			Expect(err).NotTo(HaveOccurred())
			return certPEM
		}),
	)

	It("is the CN alone when autosigned", func() {
		myCA.AutosignConfig = ca.AutosignConfig{Mode: "true"}
		signed, err := myCA.SaveRequest(ctx, subject,
			csrWith(rdn(atv(oidO, "system:masters")), rdn(atv(oidCN, subject))))
		Expect(err).NotTo(HaveOccurred())
		Expect(signed).To(BeTrue())
		certPEM, err := store.GetCert(ctx, subject)
		Expect(err).NotTo(HaveOccurred())
		expectCNOnly(certPEM)
	})

	It("is recorded in the inventory under the certname", func() {
		submit(csrWith(rdn(atv(oidO, "system:masters")), rdn(atv(oidCN, subject))))
		certPEM, err := myCA.Sign(ctx, subject)
		Expect(err).NotTo(HaveOccurred())
		cert := parseCert(certPEM)

		inventory, err := store.ReadInventory(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(inventory)).To(ContainSubstring("/CN=" + subject + "\n"))
		Expect(string(inventory)).NotTo(ContainSubstring("system:masters"))
		Expect(strings.ToUpper(string(inventory))).To(ContainSubstring(
			strings.ToUpper(cert.SerialNumber.Text(16))))
	})

	Context("when the request names more than the CN", func() {
		var logged *bytes.Buffer

		BeforeEach(func() {
			logged = &bytes.Buffer{}
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
			DeferCleanup(slog.SetDefault, orig)
		})

		It("warns with each dropped attribute's OID and never its value", func() {
			submit(csrWith(
				rdn(atv(oidO, "forged\nlevel=ERROR")),
				rdn(atv(oidCN, "other.example.com")),
				rdn(atv(oidCN, subject))))
			Expect(logged.String()).To(ContainSubstring("will be dropped"))
			Expect(logged.String()).To(ContainSubstring(`oids="[2.5.4.10 2.5.4.3]" dropped=2`))
			Expect(logged.String()).NotTo(ContainSubstring("forged"))
			Expect(logged.String()).NotTo(ContainSubstring("other.example.com"))
		})

		It("counts a repeat of the certname's own CN as dropped", func() {
			submit(csrWith(rdn(atv(oidCN, subject)), rdn(atv(oidCN, subject))))
			Expect(logged.String()).To(ContainSubstring("oids=[2.5.4.3] dropped=1"))
		})

		// The route is unauthenticated and a 1 MiB body holds tens of thousands
		// of attributes, so what is logged must not grow with the request.
		It("writes one record of bounded size however much the request carries", func() {
			var rdns []pkix.RelativeDistinguishedNameSET
			for range 3000 {
				rdns = append(rdns, rdn(atv(oidO, "repeated")))
			}
			for i := range 3000 {
				rdns = append(rdns, rdn(atv(asn1.ObjectIdentifier{1, 2, 3, i}, "distinct")))
			}
			submit(csrWith(append(rdns, rdn(atv(oidCN, subject)))...))

			Expect(strings.Count(logged.String(), "\n")).To(Equal(1))
			Expect(logged.String()).To(ContainSubstring("dropped=6000"))
			// The first 16 distinct OIDs: O, then 1.2.3.0 to 1.2.3.14.
			Expect(logged.String()).To(ContainSubstring(`oids="[2.5.4.10 1.2.3.0 `))
			Expect(logged.String()).To(ContainSubstring(` 1.2.3.14]"`))
			Expect(logged.Len()).To(BeNumerically("<", 1024))
		})

		It("cuts short an OID too long to log whole", func() {
			long := make(asn1.ObjectIdentifier, 20000)
			long[0], long[1] = 1, 2
			for i := 2; i < len(long); i++ {
				long[i] = 7
			}
			submit(csrWith(rdn(atv(long, "x")), rdn(atv(oidCN, subject))))

			Expect(logged.String()).To(ContainSubstring("1.2" + strings.Repeat(".7", 30) + "..."))
			Expect(logged.Len()).To(BeNumerically("<", 1024))
		})

		// A request copied into the store, or pending since before submission
		// warned, is first read when it is signed.
		It("warns when a stored request that submission never saw is signed", func() {
			Expect(store.SaveCSR(ctx, subject, csrWith(
				rdn(atv(oidO, "forged\nlevel=ERROR")),
				rdn(atv(oidCN, "other.example.com"))))).To(Succeed())
			_, err := myCA.Sign(ctx, subject)
			Expect(err).NotTo(HaveOccurred())
			Expect(strings.Count(logged.String(), "will be dropped")).To(Equal(1))
			Expect(logged.String()).To(ContainSubstring("subject=" + subject))
			Expect(logged.String()).To(ContainSubstring(`oids="[2.5.4.10 2.5.4.3]" dropped=2`))
			Expect(logged.String()).NotTo(ContainSubstring("forged"))
			Expect(logged.String()).NotTo(ContainSubstring("other.example.com"))
		})

		It("warns once, not twice, for a request autosigned on submission", func() {
			myCA.AutosignConfig = ca.AutosignConfig{Mode: "true"}
			signed, err := myCA.SaveRequest(ctx, subject,
				csrWith(rdn(atv(oidO, "one")), rdn(atv(oidCN, subject))))
			Expect(err).NotTo(HaveOccurred())
			Expect(signed).To(BeTrue())
			Expect(strings.Count(logged.String(), "will be dropped")).To(Equal(1))
		})

		It("says nothing about a CN-only request", func() {
			submit(csrWith(rdn(atv(oidCN, subject))))
			_, err := myCA.Sign(ctx, subject)
			Expect(err).NotTo(HaveOccurred())
			Expect(logged.String()).NotTo(ContainSubstring("will be dropped"))
		})
	})

	// Renewal recreates the presented certificate, as OpenVox Server does, so
	// a certificate issued with more than the CN keeps it.
	It("is carried forward by renewal from a certificate that already has more", func() {
		keyBlock, _ := pem.Decode(cachedKeyPEM)
		caKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			caKey, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		}
		Expect(err).NotTo(HaveOccurred())
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())

		notBefore := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(0x4242),
			Subject:      pkix.Name{CommonName: subject, Organization: []string{"legacy"}},
			NotBefore:    notBefore,
			NotAfter:     notBefore.Add(365 * 24 * time.Hour),
		}, myCA.CACert, leafKey.Public(), caKey)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.SaveCert(ctx, subject,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))).To(Succeed())
		Expect(store.AppendInventory(ctx, storage.FormatInventoryLine(
			"4242", notBefore, notBefore.Add(365*24*time.Hour), subject))).To(Succeed())

		renewed, err := myCA.RenewStored(ctx, subject, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(parseCert(renewed).Subject.Organization).To(Equal([]string{"legacy"}))
	})
})
