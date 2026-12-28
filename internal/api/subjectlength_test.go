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

package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/api"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

var _ = Describe("The certname length limit over HTTP", func() {
	var (
		ctx     = context.Background()
		store   *storage.StorageService
		myCA    *ca.CA
		handler http.Handler
		logs    *bytes.Buffer

		longest = strings.Repeat("a", 247)
		tooLong = strings.Repeat("a", 248)
		huge    = strings.Repeat("a", 100_000)
	)

	BeforeEach(func() {
		store = storage.New(GinkgoT().TempDir())
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(myCA.Init(ctx)).To(Succeed())
		server := api.New(myCA)
		handler = server.Routes()

		logs = &bytes.Buffer{}
		orig := slog.Default()
		// INFO, the default level: DEBUG records are not bounded by this.
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
		DeferCleanup(slog.SetDefault, orig)
	})

	do := func(method, path string, body []byte) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest(method, "/puppet-ca/v1"+path, bytes.NewReader(body)))
		return rr
	}
	csrFor := func(subject string) []byte {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		return csrPEM
	}

	It("accepts a submission for 247 bytes", func() {
		Expect(do("PUT", "/certificate_request/"+longest, csrFor(longest)).Code).To(Equal(http.StatusOK))
		Expect(store.HasCSR(ctx, longest)).To(BeTrue())
	})

	// The route needs no client certificate, so neither the answer nor the
	// record may repeat the name. 400 keeps the agent waiting.
	DescribeTable("refuses a longer submission with 400, repeating the name nowhere",
		func(subject string) {
			rr := do("PUT", "/certificate_request/"+subject, csrFor("x.example"))
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
			Expect(rr.Body.String()).To(Equal(ca.SubjectTooLongMessage + "\n"))
			Expect(strings.Count(logs.String(), "\n")).To(Equal(1))
			Expect(logs.String()).To(ContainSubstring("subject name is too long"))
			Expect(logs.String()).NotTo(ContainSubstring("aaaa"))
			Expect(logs.Len()).To(BeNumerically("<", 512))
		},
		Entry("248 bytes", tooLong),
		Entry("100,000 bytes", huge),
		// Length is decided first on this route: see the handler.
		Entry("248 bytes ending in '.'", strings.Repeat("a", 247)+"."),
	)

	It("refuses to sign a longer request stored earlier", func() {
		Expect(store.SaveCSR(ctx, tooLong, csrFor(tooLong))).To(Succeed())
		rr := do("PUT", "/certificate_status/"+tooLong, []byte(`{"desired_state":"signed"}`))
		Expect(rr.Code).To(Equal(http.StatusConflict))
		Expect(rr.Body.String()).To(HavePrefix(ca.SubjectTooLongMessage))
		Expect(rr.Body.String()).To(ContainSubstring("clean the request"))
	})

	It("refuses to generate for 248 bytes with 400", func() {
		rr := do("POST", "/generate/"+tooLong, nil)
		Expect(rr.Code).To(Equal(http.StatusBadRequest))
		Expect(rr.Body.String()).To(Equal(ca.SubjectTooLongMessage + "\n"))
		Expect(logs.String()).To(ContainSubstring("subject name is too long"))
		Expect(logs.String()).NotTo(ContainSubstring("aaaa"))
		Expect(store.HasCert(ctx, tooLong)).To(BeFalse())
	})

	// Lookups refuse no name, and write nothing at the default level for one
	// that is not there, however long.
	DescribeTable("answers a lookup of a very long name with 404 and no record",
		func(path string) {
			Expect(do("GET", path+huge, nil).Code).To(Equal(http.StatusNotFound))
			Expect(logs.String()).To(BeEmpty())
		},
		Entry("of a certificate", "/certificate/"),
		Entry("of a certificate request", "/certificate_request/"),
		Entry("of a public status", "/certificate_status/"),
	)

	It("still serves and cleans a request stored for a longer name", func() {
		name := strings.Repeat("b", 251)
		Expect(store.SaveCSR(ctx, name, csrFor(name))).To(Succeed())
		Expect(do("GET", "/certificate_request/"+name, nil).Code).To(Equal(http.StatusOK))
		Expect(do("GET", "/certificate_status/"+name, nil).Code).To(Equal(http.StatusOK))
		Expect(do("DELETE", "/certificate_status/"+name, nil).Code).To(Equal(http.StatusNoContent))
	})

	It("still serves, revokes and cleans a certificate issued for a longer name", func() {
		name := strings.Repeat("b", 251)
		block, _ := pem.Decode(csrFor(name))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		notBefore := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		notAfter := notBefore.Add(24 * time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(0x4242),
			Subject:      csr.Subject,
			NotBefore:    notBefore,
			NotAfter:     notAfter,
		}, myCA.CACert, csr.PublicKey, myCA.CAKey)
		Expect(err).NotTo(HaveOccurred())
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		Expect(store.SaveCert(ctx, name, certPEM)).To(Succeed())
		Expect(store.AppendInventory(ctx,
			storage.FormatInventoryLine("4242", notBefore, notAfter, name))).To(Succeed())

		rr := do("GET", "/certificate/"+name, nil)
		Expect(rr.Code).To(Equal(http.StatusOK))
		Expect(rr.Body.Bytes()).To(Equal(certPEM))
		Expect(do("PUT", "/certificate_status/"+name,
			[]byte(`{"desired_state":"revoked"}`)).Code).To(Equal(http.StatusNoContent))
		Expect(do("DELETE", "/certificate_status/"+name, nil).Code).To(Equal(http.StatusNoContent))
		Expect(store.HasCert(ctx, name)).To(BeFalse())
	})
})
