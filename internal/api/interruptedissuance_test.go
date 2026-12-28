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

package api_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/api"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// appendHookBackend runs onAppend once, before the next inventory write.
type appendHookBackend struct {
	*storage.SQLBackend
	onAppend func(context.Context)
	// refuseCerts and refuseProjections make those writes fail.
	refuseCerts, refuseProjections bool
}

func (b *appendHookBackend) Put(ctx context.Context, key string, data []byte, kind storage.BlobKind) error {
	if b.refuseCerts && strings.HasPrefix(key, storage.CertKey("")) {
		return errWriteRefused
	}
	return b.SQLBackend.Put(ctx, key, data, kind)
}

func (b *appendHookBackend) SetProjection(ctx context.Context, serial string, proj storage.CertProjection) error {
	if b.refuseProjections {
		return errWriteRefused
	}
	return b.SQLBackend.SetProjection(ctx, serial, proj)
}

var errWriteRefused = errors.New("simulated: write refused")

func (b *appendHookBackend) AppendEntry(ctx context.Context, rec storage.CertRecord, newHead func([]byte) []byte) error {
	if h := b.onAppend; h != nil {
		b.onAppend = nil
		h(ctx)
	}
	return b.SQLBackend.AppendEntry(ctx, rec, newHead)
}

var _ = Describe("A client that disconnects while its certificate is recorded (#921)", func() {
	It("leaves the certificate both stored and in the inventory", func() {
		const subject = "node1.example.com"
		ctx := context.Background()
		dir := GinkgoT().TempDir()
		inner, err := storage.NewSQLBackend(storage.SQLConfig{
			Dialect: storage.SQLitePure, DSN: "file:" + filepath.Join(dir, "ca.db"),
		})
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(inner.Close)
		Expect(inner.EnsureReady(ctx)).To(Succeed())
		backend := &appendHookBackend{SQLBackend: inner}
		store := storage.NewWithBackend(backend, filepath.Join(dir, "private"))
		myCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		myCA.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		Expect(myCA.Init(ctx)).To(Succeed())
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(ctx, subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())

		// The server's own context for the request, which net/http cancels when
		// it notices that the client has gone.
		requestCtx := make(chan context.Context, 1)
		handled := make(chan struct{})
		routes := api.New(myCA).Routes()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				requestCtx <- r.Context()
				defer close(handled)
			}
			routes.ServeHTTP(w, r)
		}))
		DeferCleanup(srv.Close)

		clientCtx, disconnect := context.WithCancel(ctx)
		defer disconnect()
		noticed := false
		backend.onAppend = func(context.Context) {
			disconnect()
			select {
			case <-(<-requestCtx).Done():
				noticed = true
			case <-time.After(10 * time.Second):
			}
		}

		req, err := http.NewRequestWithContext(clientCtx, http.MethodPut,
			srv.URL+"/puppet-ca/v1/certificate_status/"+subject, strings.NewReader(`{"desired_state":"signed"}`))
		Expect(err).NotTo(HaveOccurred())
		_, err = http.DefaultClient.Do(req)
		Expect(err).To(MatchError(context.Canceled))
		Eventually(handled).WithTimeout(20 * time.Second).Should(BeClosed())
		Expect(noticed).To(BeTrue(), "the server must have seen the client go during the inventory write")

		resp, err := http.Get(srv.URL + "/puppet-ca/v1/certificate/" + subject)
		Expect(err).NotTo(HaveOccurred())
		defer resp.Body.Close()
		Expect(resp.StatusCode).To(Equal(http.StatusOK))
		served, err := io.ReadAll(resp.Body)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(served)
		Expect(block).NotTo(BeNil())
		entries, err := inner.Entries(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(entries).To(HaveLen(1))
		Expect(ca.SerialFromPEM(served).Text(16)).To(Equal(strings.ToLower(entries[0].Serial)))
	})
})

var _ = Describe("The status list when an issuance did not finish (#921)", func() {
	const subject = "node1.example.com"

	var (
		ctx     context.Context
		backend *appendHookBackend
		store   *storage.StorageService
		myCA    *ca.CA
	)

	newCA := func() *ca.CA {
		GinkgoHelper()
		c := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		c.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		c.LeafKeyConfig = c.CAKeyConfig
		Expect(c.Init(ctx)).To(Succeed())
		return c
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
		backend = &appendHookBackend{SQLBackend: inner}
		store = storage.NewWithBackend(backend, filepath.Join(dir, "private"))
		myCA = newCA()
	})

	get := func(path string, into any) {
		GinkgoHelper()
		w := httptest.NewRecorder()
		api.New(myCA).Routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/puppet-ca/v1/"+path, nil))
		Expect(w.Code).To(Equal(http.StatusOK))
		Expect(json.Unmarshal(w.Body.Bytes(), into)).To(Succeed())
	}
	// listed returns subject's entry in the list, having checked that it is
	// what the route for the one subject answers.
	listed := func() api.CertStatusResponse {
		GinkgoHelper()
		var all []api.CertStatusResponse
		var one api.CertStatusResponse
		get("certificate_statuses/all", &all)
		get("certificate_status/"+subject, &one)
		Expect(all).To(HaveLen(1))
		Expect(all[0]).To(Equal(one))
		return one
	}
	projected := func() bool {
		GinkgoHelper()
		records, _, err := store.CertStatuses(ctx, "")
		Expect(err).NotTo(HaveOccurred())
		Expect(records).To(HaveLen(1))
		return records[0].Fingerprint != ""
	}

	It("shows the certificate in use after a renewal that could not be stored", func() {
		_, err := myCA.Generate(ctx, subject, nil)
		Expect(err).NotTo(HaveOccurred())
		before := listed()
		Expect(projected()).To(BeTrue(), "a finished issuance must not cost the list a read of the certificate")

		backend.refuseCerts = true
		_, err = myCA.RenewStored(ctx, subject, nil)
		Expect(err).To(MatchError(errWriteRefused))
		Expect(listed()).To(Equal(before))
	})

	It("still shows a request that could not be signed as requested", func() {
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(ctx, subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())

		backend.refuseCerts = true
		_, err = myCA.Sign(ctx, subject)
		Expect(err).To(MatchError(errWriteRefused))
		Expect(listed().State).To(Equal("requested"))
	})

	It("shows a new certificate whose index details could not be written, and repairs them at the next start", func() {
		backend.refuseProjections = true
		res, err := myCA.Generate(ctx, subject, nil)
		Expect(err).NotTo(HaveOccurred(), "the certificate is issued by then")
		block, _ := pem.Decode(res.CertificatePEM)
		Expect(block).NotTo(BeNil())
		Expect(listed().Fingerprint).To(BeEquivalentTo(strings.ToUpper(ca.SHA256ColonFingerprint(block.Bytes))))
		Expect(projected()).To(BeFalse())

		backend.refuseProjections = false
		myCA = newCA()
		Expect(projected()).To(BeTrue())
	})
})
