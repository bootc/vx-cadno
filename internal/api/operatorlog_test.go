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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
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

// At the default verbosity an operator has to be able to say where a request
// came from, what was issued and which client changed something, so these specs
// capture at INFO: a record left at Debug is a record that is not there.
var _ = Describe("Operator log records at the default level", func() {
	const (
		peerIP = "192.0.2.1" // httptest.NewRequest's RemoteAddr
		admin  = "admin.test"
		base   = "/puppet-ca/v1/"
	)
	var (
		ctx     = context.Background()
		myCA    *ca.CA
		backend *storageFaultBackend
		srv     *api.Server
		logs    *bytes.Buffer
	)

	newCA := func(autosign string) {
		GinkgoHelper()
		dir := GinkgoT().TempDir()
		backend = newStorageFaultBackend(storage.NewFilesystemBackend(dir))
		store := storage.NewWithBackend(backend, filepath.Join(dir, "private"))
		myCA = ca.New(store, ca.AutosignConfig{Mode: autosign}, "puppet.test")
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		Expect(myCA.Init(ctx)).To(Succeed())
		srv = api.New(myCA)
	}

	// capture starts the capture after the fixture, so only the requests under
	// test reach the buffer.
	capture := func() {
		logs = &bytes.Buffer{}
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
		DeferCleanup(func() { slog.SetDefault(orig) })
	}

	BeforeEach(func() {
		newCA("off")
		capture()
	})

	serveAs := func(cn, method, path string, body []byte) int {
		GinkgoHelper()
		req := withClientCert(httptest.NewRequest(method, path, bytes.NewReader(body)),
			&x509.Certificate{Subject: pkix.Name{CommonName: cn}})
		rec := httptest.NewRecorder()
		srv.Routes().ServeHTTP(rec, req)
		return rec.Code
	}
	serve := func(method, path, body string) int {
		GinkgoHelper()
		return serveAs(admin, method, path, []byte(body))
	}

	// records returns the captured records with this message.
	records := func(msg string) []map[string]any {
		GinkgoHelper()
		var found []map[string]any
		for line := range strings.Lines(logs.String()) {
			var record map[string]any
			Expect(json.Unmarshal([]byte(line), &record)).To(Succeed())
			if record["msg"] == msg {
				found = append(found, record)
			}
		}
		return found
	}
	// only returns the one record with this message, failing on any other count.
	only := func(msg string) map[string]any {
		GinkgoHelper()
		found := records(msg)
		Expect(found).To(HaveLen(1), "records %q in:\n%s", msg, logs.String())
		return found[0]
	}
	byClient := func(record map[string]any) {
		GinkgoHelper()
		Expect(record).To(HaveKeyWithValue("level", "INFO"))
		Expect(record).To(HaveKeyWithValue("client", HaveKeyWithValue("cn", admin)))
		Expect(record).To(HaveKeyWithValue("client_ip", peerIP))
	}

	// revocation asserts the one audit event of a request that took count
	// certificates out of service: it names the client and no certname.
	revocation := func(request string, count int) {
		GinkgoHelper()
		var events []map[string]any
		for line := range strings.Lines(logs.String()) {
			var record map[string]any
			Expect(json.Unmarshal([]byte(line), &record)).To(Succeed())
			if record["event"] == "certificate.revoked" {
				events = append(events, record)
			}
		}
		Expect(events).To(HaveLen(1), logs.String())
		byClient(events[0])
		Expect(events[0]).To(HaveKeyWithValue("request", request))
		// The metric and the high-rate warning use this name for what happened
		// to a node, which is a revoke whichever request did it.
		Expect(events[0]).NotTo(HaveKey("operation"))
		Expect(events[0]).To(HaveKeyWithValue("count", BeNumerically("==", count)))
		Expect(events[0]).NotTo(HaveKey("subject"))
		Expect(events[0]).NotTo(HaveKey("serial"))
		Expect(events[0]).NotTo(HaveKey("revoked"))
	}
	noRevocationEvent := func() {
		GinkgoHelper()
		Expect(logs.String()).NotTo(ContainSubstring("certificate.revoked"))
	}

	pending := func(subject string) {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		Expect(myCA.Storage.SaveCSR(ctx, subject, csrPEM)).To(Succeed())
	}

	Describe("PUT /certificate_request", func() {
		const msg = "PUT certificate_request"

		submit := func(subject, csrCN string) int {
			GinkgoHelper()
			csrPEM, err := testutil.GenerateCSR(csrCN)
			Expect(err).NotTo(HaveOccurred())
			return serveAs("", "PUT", base+"certificate_request/"+subject, csrPEM)
		}

		It("records the subject and peer address of an autosigned request, and the certificate it was given", func() {
			newCA("true")
			Expect(submit("node1.test", "node1.test")).To(Equal(http.StatusOK))

			record := only(msg)
			Expect(record).To(HaveKeyWithValue("level", "INFO"))
			Expect(record).To(HaveKeyWithValue("subject", "node1.test"))
			Expect(record).To(HaveKeyWithValue("client_ip", peerIP))

			signed := only("Certificate signed")
			Expect(signed).To(HaveKeyWithValue("level", "INFO"))
			Expect(signed).To(HaveKeyWithValue("subject", "node1.test"))
			Expect(signed).To(HaveKey("serial"))
			Expect(signed).To(HaveKey("not_after"))
		})

		It("names the client of a submission made with a certificate", func() {
			csrPEM, err := testutil.GenerateCSR("node1.test")
			Expect(err).NotTo(HaveOccurred())
			Expect(serveAs(admin, "PUT", base+"certificate_request/node1.test", csrPEM)).To(Equal(http.StatusOK))
			byClient(only(msg))
		})

		It("records a submission that is refused as a duplicate", func() {
			pending("node1.test")
			Expect(submit("node1.test", "node1.test")).To(Equal(http.StatusBadRequest))
			Expect(only(msg)).To(HaveKeyWithValue("client_ip", peerIP))
		})

		It("records a submission refused for its contents", func() {
			Expect(submit("node1.test", "other.test")).To(Equal(http.StatusBadRequest))
			Expect(only(msg)).To(HaveKeyWithValue("subject", "node1.test"))
		})

		It("records nothing for a submission the rate limiter turned away", func() {
			srv.CSRRateLimit = 1
			handler := srv.Routes()
			put := func() int {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequest("PUT", base+"certificate_request/node1.test", nil))
				return rec.Code
			}
			Expect(put()).NotTo(Equal(http.StatusTooManyRequests))
			Expect(put()).To(Equal(http.StatusTooManyRequests))
			Expect(records(msg)).To(HaveLen(1))
		})

		It("records a submission refused only for how its certname ends", func() {
			Expect(submit("node1.test.", "node1.test.")).To(Equal(http.StatusBadRequest))
			Expect(only(msg)).To(HaveKeyWithValue("subject", "node1.test."))
		})

		It("records nothing for a subject that is not a valid certname", func() {
			Expect(serve("PUT", base+"certificate_request/bad%0Aname", "")).To(Equal(http.StatusBadRequest))
			Expect(records(msg)).To(BeEmpty())
		})
	})

	Describe("PUT /certificate_status", func() {
		status := base + "certificate_status/node1.test"

		It("names who signed", func() {
			pending("node1.test")
			Expect(serve("PUT", status, `{"desired_state":"signed"}`)).To(Equal(http.StatusNoContent))
			record := only("Client signed certificate")
			byClient(record)
			Expect(record).To(HaveKeyWithValue("subject", "node1.test"))
		})

		It("claims no signature when there was nothing to sign", func() {
			Expect(serve("PUT", status, `{"desired_state":"signed"}`)).NotTo(Equal(http.StatusNoContent))
			Expect(records("Client signed certificate")).To(BeEmpty())
		})

		It("audits a revocation once, and nothing for repeating it", func() {
			storeNodeCerts(ctx, myCA, "node1.test")
			Expect(serve("PUT", status, `{"desired_state":"revoked"}`)).To(Equal(http.StatusNoContent))
			Expect(serve("PUT", status, `{"desired_state":"revoked"}`)).To(Equal(http.StatusNoContent))
			revocation("revoke", 1)
		})

		It("audits a revocation the request then failed after", func() {
			// The superseded certificate is found on its own list and revoked.
			// The one in use cannot be, for want of anything to find it by.
			myCA.SupersedeAfter = time.Hour
			_, err := myCA.Generate(ctx, "node1.test", nil)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.RenewStored(ctx, "node1.test", nil)
			Expect(err).NotTo(HaveOccurred())
			backend.get[storage.KeyInventory] = errStorageDown
			Expect(myCA.Storage.SaveCert(ctx, "node1.test", []byte("not a certificate"))).To(Succeed())

			Expect(serve("PUT", status, `{"desired_state":"revoked"}`)).NotTo(Equal(http.StatusNoContent))
			revocation("revoke", 1)
		})

		It("audits nothing for an unknown subject", func() {
			Expect(serve("PUT", status, `{"desired_state":"revoked"}`)).To(Equal(http.StatusNotFound))
			noRevocationEvent()
		})
	})

	Describe("PUT /certificate_status_by_serial", func() {
		revoke := func(serial, body string) int {
			GinkgoHelper()
			return serve("PUT", base+"certificate_status_by_serial/"+serial, body)
		}

		It("audits a forced revocation, and keeps the record that says it was forced", func() {
			serial := storeNodeCerts(ctx, myCA, "node1.test")[0]
			Expect(revoke(serial, `{"desired_state":"revoked","force":true}`)).To(Equal(http.StatusNoContent))
			byClient(only("Forced revocation by serial"))
			revocation("revoke", 1)
		})

		It("audits a superseded serial once, and nothing for repeating it", func() {
			serial := storeNodeCerts(ctx, myCA, "node1.test")[0]
			storeNodeCerts(ctx, myCA, "node1.test")
			Expect(revoke(serial, `{"desired_state":"revoked"}`)).To(Equal(http.StatusNoContent))
			Expect(revoke(serial, `{"desired_state":"revoked"}`)).To(Equal(http.StatusNoContent))
			revocation("revoke", 1)
		})

		It("audits nothing for a serial that was refused", func() {
			serial := storeNodeCerts(ctx, myCA, "node1.test")[0]
			Expect(revoke(serial, `{"desired_state":"revoked"}`)).To(Equal(http.StatusConflict))
			noRevocationEvent()
		})
	})

	Describe("POST /sign and /sign/all", func() {
		const msg = "Client signed certificates"

		It("counts what was signed and what was not, naming none", func() {
			pending("node1.test")
			Expect(serve("POST", base+"sign",
				`{"certnames":["node1.test","absent.test","x\nmsg=forged"]}`)).To(Equal(http.StatusOK))
			record := only(msg)
			byClient(record)
			Expect(record).NotTo(HaveKey("signed"))
			Expect(record).To(HaveKeyWithValue("signed_count", BeNumerically("==", 1)))
			Expect(record).To(HaveKeyWithValue("no_csr", BeNumerically("==", 2)))
			Expect(record).To(HaveKeyWithValue("failed", BeNumerically("==", 0)))
		})

		It("counts a request that could not be signed", func() {
			pending("node1.test")
			Expect(myCA.Storage.SaveCSR(ctx, "node2.test", []byte("not a CSR"))).To(Succeed())
			Expect(serve("POST", base+"sign",
				`{"certnames":["node1.test","node2.test"]}`)).To(Equal(http.StatusOK))
			record := only(msg)
			Expect(record).To(HaveKeyWithValue("signed_count", BeNumerically("==", 1)))
			Expect(record).To(HaveKeyWithValue("failed", BeNumerically("==", 1)))
			Expect(record).To(HaveKeyWithValue("no_csr", BeNumerically("==", 0)))
		})

		It("records nothing when nothing was signed", func() {
			Expect(serve("POST", base+"sign", `{"certnames":["absent.test"]}`)).To(Equal(http.StatusOK))
			Expect(serve("POST", base+"sign/all", "")).To(Equal(http.StatusOK))
			Expect(records(msg)).To(BeEmpty())
		})

		It("names who signed every pending request", func() {
			pending("node1.test")
			pending("node2.test")
			Expect(serve("POST", base+"sign/all", "")).To(Equal(http.StatusOK))
			record := only(msg)
			byClient(record)
			Expect(record).To(HaveKeyWithValue("signed_count", BeNumerically("==", 2)))
		})
	})

	Describe("cleaning", func() {
		const (
			one  = "Client cleaned certificate"
			bulk = "Client cleaned certificates"
		)

		It("audits cleaning one node, with no second record", func() {
			storeNodeCerts(ctx, myCA, "node1.test")
			Expect(serve("DELETE", base+"certificate_status/node1.test", "")).To(Equal(http.StatusNoContent))
			revocation("clean", 1)
			Expect(records(one)).To(BeEmpty())
		})

		It("records a clean that revoked nothing as an ordinary record", func() {
			pending("node1.test")
			Expect(serve("DELETE", base+"certificate_status/node1.test", "")).To(Equal(http.StatusNoContent))
			record := only(one)
			byClient(record)
			Expect(record).To(HaveKeyWithValue("subject", "node1.test"))
			noRevocationEvent()
		})

		It("claims nothing for a node that is not there", func() {
			Expect(serve("DELETE", base+"certificate_status/absent.test", "")).To(Equal(http.StatusNotFound))
			Expect(serve("PUT", base+"clean", bulkCleanBody("absent.test", "x\nmsg=forged"))).To(Equal(http.StatusOK))
			Expect(records(one)).To(BeEmpty())
			Expect(records(bulk)).To(BeEmpty())
			noRevocationEvent()
		})

		It("audits a certificate it revoked and could then not delete", func() {
			storeNodeCerts(ctx, myCA, "node1.test")
			backend.del[storage.CertKey("node1.test")] = errStorageDown
			Expect(serve("DELETE", base+"certificate_status/node1.test", "")).To(Equal(http.StatusServiceUnavailable))
			revocation("clean", 1)
			Expect(records(one)).To(BeEmpty())
		})

		It("records what a clean deleted before it failed, when it revoked nothing", func() {
			storeNodeCerts(ctx, myCA, "node1.test")
			Expect(myCA.Revoke(ctx, "node1.test")).To(Equal(1))
			pending("node1.test")
			backend.del[storage.CSRKey("node1.test")] = errStorageDown
			Expect(serve("DELETE", base+"certificate_status/node1.test", "")).To(Equal(http.StatusServiceUnavailable))
			record := only(one)
			byClient(record)
			Expect(record).To(HaveKeyWithValue("subject", "node1.test"))
			noRevocationEvent()
		})

		It("names every node a bulk clean only deleted, at most 32 to a record", func() {
			var names []any
			var certnames []string
			for i := range 40 {
				certnames = append(certnames, fmt.Sprintf("node%02d.test", i))
				names = append(names, certnames[i])
				pending(certnames[i])
			}
			Expect(serve("PUT", base+"clean", bulkCleanBody(certnames...))).To(Equal(http.StatusOK))
			found := records(bulk)
			Expect(found).To(HaveLen(2))
			for _, record := range found {
				byClient(record)
			}
			Expect(found[0]).To(HaveKeyWithValue("deleted", Equal(names[:32])))
			Expect(found[0]).To(HaveKeyWithValue("deleted_count", BeNumerically("==", 32)))
			Expect(found[1]).To(HaveKeyWithValue("deleted", Equal(names[32:])))
			Expect(found[1]).To(HaveKeyWithValue("deleted_count", BeNumerically("==", 8)))
		})

		It("audits a partly failed bulk clean once, and lists what it only deleted", func() {
			storeNodeCerts(ctx, myCA, "node1.test", "stuck.test")
			pending("pending.test")
			backend.del[storage.CertKey("stuck.test")] = errStorageDown
			Expect(serve("PUT", base+"clean",
				bulkCleanBody("node1.test", "stuck.test", "pending.test", "absent.test", "node1.test"))).
				To(Equal(http.StatusOK))
			revocation("clean", 2)
			record := only(bulk)
			byClient(record)
			Expect(record).To(HaveKeyWithValue("deleted", Equal([]any{"pending.test"})))
			Expect(record).To(HaveKeyWithValue("deleted_count", BeNumerically("==", 1)))
		})

		Context("before a bulk clean starts", func() {
			const requested = "Bulk clean requested"

			// Written first, so that a clean cut off part-way by a restart has
			// already said who sent it: the audit event comes only at the end.
			It("names the client ahead of the first revocation", func() {
				storeNodeCerts(ctx, myCA, "node1.test", "node2.test")
				Expect(serve("PUT", base+"clean",
					bulkCleanBody("node1.test", "node2.test", "x\nmsg=forged"))).To(Equal(http.StatusOK))
				record := only(requested)
				byClient(record)
				Expect(record).To(HaveKeyWithValue("requested_count", BeNumerically("==", 3)))
				Expect(fmt.Sprint(record)).NotTo(Or(ContainSubstring("node1.test"), ContainSubstring("forged")))
				Expect(strings.Index(logs.String(), requested)).
					To(BeNumerically("<", strings.Index(logs.String(), "Certificate revoked")))
			})

			It("names the client when every node then fails", func() {
				storeNodeCerts(ctx, myCA, "node1.test", "node2.test")
				backend.get[storage.KeyCRL] = errStorageDown
				Expect(serve("PUT", base+"clean",
					bulkCleanBody("node1.test", "node2.test"))).To(Equal(http.StatusOK))
				Expect(records("Bulk clean failed")).To(HaveLen(2))
				byClient(only(requested))
				noRevocationEvent()
			})

			It("records nothing for a body that names no node or cannot be read", func() {
				Expect(serve("PUT", base+"clean", bulkCleanBody())).To(Equal(http.StatusBadRequest))
				Expect(serve("PUT", base+"clean", "{")).To(Equal(http.StatusBadRequest))
				Expect(records(requested)).To(BeEmpty())
			})
		})

		It("audits a bulk clean once, with no second record", func() {
			storeNodeCerts(ctx, myCA, "node1.test", "node2.test", "node3.test")
			Expect(serve("PUT", base+"clean",
				bulkCleanBody("node1.test", "node2.test", "node3.test"))).To(Equal(http.StatusOK))
			revocation("clean", 3)
			Expect(records(bulk)).To(BeEmpty())
		})
	})

	// The metric counts the node once; the audit event counts certificates.
	DescribeTable("counts every certificate a request revoked, however few nodes held them",
		func(method, path, body, request string, count int) {
			storeNodeCerts(ctx, myCA, "node1.test", "node1.test", "node1.test", "node2.test")
			Expect(serve(method, base+path, body)).To(BeNumerically("<", 300))
			revocation(request, count)
			Expect(records("Certificate revoked")).To(HaveLen(count))
		},
		Entry("revoking one node", "PUT", "certificate_status/node1.test", `{"desired_state":"revoked"}`, "revoke", 3),
		Entry("cleaning one node", "DELETE", "certificate_status/node1.test", "", "clean", 3),
		Entry("cleaning two nodes at once", "PUT", "clean", bulkCleanBody("node1.test", "node2.test"), "clean", 4),
	)

	Describe("DELETE /certificate_request", func() {
		const msg = "Client deleted certificate request"
		path := base + "certificate_request/node1.test"

		It("names who rejected the request", func() {
			pending("node1.test")
			Expect(serve("DELETE", path, "")).To(Equal(http.StatusNoContent))
			record := only(msg)
			byClient(record)
			Expect(record).To(HaveKeyWithValue("subject", "node1.test"))
		})

		It("claims nothing when there was no request", func() {
			Expect(serve("DELETE", path, "")).To(Equal(http.StatusNotFound))
			Expect(records(msg)).To(BeEmpty())
		})
	})

	Describe("POST /generate", func() {
		const msg = "Client generated certificate"

		It("names who generated, and claims nothing for the conflict that follows", func() {
			Expect(serve("POST", base+"generate/node1.test", "")).To(Equal(http.StatusOK))
			Expect(serve("POST", base+"generate/node1.test", "")).To(Equal(http.StatusConflict))
			record := only(msg)
			byClient(record)
			Expect(record).To(HaveKeyWithValue("subject", "node1.test"))
			Expect(logs.String()).NotTo(ContainSubstring("PRIVATE KEY"))
		})
	})

	Describe("PUT /certificate (import)", func() {
		const msg = "Client imported certificate"

		It("names who imported, and claims nothing for importing it again", func() {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber: big.NewInt(4242),
				Subject:      pkix.Name{CommonName: "node1.test"},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			}, myCA.CACert, &key.PublicKey, myCA.CAKey)
			Expect(err).NotTo(HaveOccurred())
			certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

			Expect(serve("PUT", base+"certificate/node1.test", certPEM)).To(Equal(http.StatusOK))
			Expect(serve("PUT", base+"certificate/node1.test", certPEM)).To(Equal(http.StatusOK))
			record := only(msg)
			byClient(record)
			Expect(record).To(HaveKeyWithValue("subject", "node1.test"))
			Expect(record).To(HaveKeyWithValue("serial", "1092"))
		})

		It("claims nothing for a rejected import", func() {
			Expect(serve("PUT", base+"certificate/node1.test", "junk")).To(Equal(http.StatusBadRequest))
			Expect(records(msg)).To(BeEmpty())
		})
	})

	Describe("PUT /certificate_revocation_list/ca", func() {
		const msg = "Client reissued CRL"
		path := base + "certificate_revocation_list/ca"

		It("names who reissued the CRL", func() {
			Expect(serve("PUT", path, "")).To(Equal(http.StatusOK))
			byClient(only(msg))
		})

		It("names who reissued a CRL that could not then be read back", func() {
			// Under the fault backend, so the fault arms on the next CRL write.
			backend.Backend = &readBackFaultBackend{Backend: backend.Backend, key: storage.KeyCRL}
			Expect(serve("PUT", path, "")).To(Equal(http.StatusServiceUnavailable))
			byClient(only(msg))
		})

		It("claims nothing when the reissue failed", func() {
			backend.get[storage.KeyCRL] = errStorageDown
			Expect(serve("PUT", path, "")).NotTo(Equal(http.StatusOK))
			Expect(records(msg)).To(BeEmpty())
		})
	})

	Describe("a request that failed", func() {
		It("names the client of a generate that signed and could not store the certificate", func() {
			backend.put[storage.CertKey("node1.test")] = errStorageDown
			Expect(serve("POST", base+"generate/node1.test", "")).To(Equal(http.StatusInternalServerError))

			Expect(records("Certificate signed")).To(BeEmpty())
			failed := only("Generate failed")
			Expect(failed).To(HaveKeyWithValue("subject", "node1.test"))
			Expect(failed).To(HaveKeyWithValue("error", MatchRegexp("serial [0-9A-F]+ is recorded in the inventory")))
			Expect(failed).To(HaveKeyWithValue("client", HaveKeyWithValue("cn", admin)))
			Expect(failed).To(HaveKeyWithValue("client_ip", peerIP))
			Expect(records("Client generated certificate")).To(BeEmpty())
		})

		It("names the client of a revocation by subject that was refused", func() {
			Expect(serve("PUT", base+"certificate_status/absent.test",
				`{"desired_state":"revoked"}`)).To(Equal(http.StatusNotFound))

			failed := only("Revoke failed")
			Expect(failed).To(HaveKeyWithValue("subject", "absent.test"))
			Expect(failed).To(HaveKeyWithValue("client", HaveKeyWithValue("cn", admin)))
			Expect(failed).To(HaveKeyWithValue("client_ip", peerIP))
		})

		It("names the client of a forced revocation by serial that was refused", func() {
			Expect(serve("PUT", base+"certificate_status_by_serial/ABCD",
				`{"desired_state":"revoked","force":true}`)).To(Equal(http.StatusNotFound))

			failed := only("RevokeSerial failed")
			Expect(failed).To(HaveKeyWithValue("force", true))
			Expect(failed).To(HaveKeyWithValue("client", HaveKeyWithValue("cn", admin)))
			Expect(failed).To(HaveKeyWithValue("client_ip", peerIP))
			Expect(records("Forced revocation by serial")).To(BeEmpty())
			noRevocationEvent()
		})
	})

	Describe("POST /renew", func() {
		It("adds the peer address to the existing record", func() {
			Expect(serve("POST", base+"generate/node1.test", "")).To(Equal(http.StatusOK))
			Expect(serve("POST", base+"renew/node1.test", "")).To(Equal(http.StatusOK))
			byClient(only("Certificate renewed by operator"))
		})
	})
})
