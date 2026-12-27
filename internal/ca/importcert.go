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

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// ErrImportInvalid is returned by ImportCertificate for any client-supplied
// input problem: malformed/undecodable PEM, a signature that does not chain
// to this CA, a CA certificate (IsCA=true), a subject that fails
// ValidateNewSubject or does not match the certificate's CN/SANs, or a
// malformed validity window. The wrapped message is safe to return to the
// caller verbatim (contains no filesystem paths).
var ErrImportInvalid = errors.New("invalid certificate for import")

// ErrSerialExists is returned by ImportCertificate when the certificate's
// serial number is already present in the inventory, under this subject or
// another one.
var ErrSerialExists = errors.New("serial number already tracked in inventory")

// ImportResult describes the outcome of a successful ImportCertificate call.
type ImportResult struct {
	Subject   string
	Serial    string // uppercase hex, no leading zeros — the form used in the inventory, CRL, and OCSP responses
	NotBefore time.Time
	NotAfter  time.Time
	Imported  bool // false when this call was a no-op (cert already stored and in the inventory)
}

// certMatchesSubject reports whether subject equals the certificate's CN or
// one of its DNS Subject Alternative Names.
func certMatchesSubject(cert *x509.Certificate, subject string) bool {
	if cert.Subject.CommonName == subject {
		return true
	}
	for _, name := range cert.DNSNames {
		if name == subject {
			return true
		}
	}
	return false
}

// ImportCertificate registers a certificate that was issued OUTSIDE this
// CA's normal signing flow (e.g. migrated from a legacy CA sharing this
// CA's key, or produced by some other offline process) into the inventory
// under the given subject, so it appears in listings, has its lifetime
// tracked, and can be revoked via Revoke(subject).
//
// certPEM must contain exactly one CERTIFICATE block whose signature
// verifies against this CA's certificate. No other x509.Verify constraint
// (validity window, key usage) is enforced, so an already-expired legacy
// certificate can still be imported for record-keeping/CRL purposes. The
// certificate's CN or one of its DNS SANs must equal subject.
//
// The caller must NOT hold c.mu. Serialises on the same cluster-wide
// per-subject lock as Sign/SignWithTTL/Renew.
//
// Returns, for errors.Is branching:
//   - ErrNotInitialized — the CA certificate or key has not been loaded.
//   - ErrImportInvalid — any client-supplied input problem (see its doc).
//   - ErrSerialExists — the certificate's serial is already tracked, unless by
//     an earlier import of this certificate that did not finish: repeating that
//     one completes it.
//   - ErrCertExists — a live certificate already exists for subject.
func (c *CA) ImportCertificate(ctx context.Context, subject string, certPEM []byte) (*ImportResult, error) {
	if c.CACert == nil || c.CAKey == nil {
		return nil, ErrNotInitialized
	}
	// The issuance grammar, not the lookup one: importing adopts a name into
	// the inventory, where it is served and renewed like one this CA issued.
	if err := ValidateNewSubject(subject); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrImportInvalid, err)
	}

	block, rest := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("%w: failed to decode certificate PEM", ErrImportInvalid)
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, fmt.Errorf("%w: PEM input contains more than one block; submit a single certificate", ErrImportInvalid)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrImportInvalid, err)
	}

	// SECURITY: prove this certificate was genuinely issued by this CA's key
	// before it can enter the trusted inventory (which feeds OCSP "good"
	// responses and by-subject revocation). CheckSignatureFrom is a pure
	// cryptographic signature check — unlike cert.Verify, it does not enforce
	// current-time validity, so an intentionally-expired legacy certificate
	// being archived is still accepted.
	if err := cert.CheckSignatureFrom(c.CACert); err != nil {
		return nil, fmt.Errorf("%w: certificate was not signed by the CA certificate: %v", ErrImportInvalid, err)
	}

	if cert.IsCA {
		return nil, fmt.Errorf("%w: refusing to import a CA certificate (use vx-cadno-ctl import for CA bundles)", ErrImportInvalid)
	}

	if !certMatchesSubject(cert, subject) {
		return nil, fmt.Errorf("%w: subject %q matches neither the certificate's CN nor its DNS SANs", ErrImportInvalid, subject)
	}

	serialStr := serialHexStr(cert.SerialNumber)
	if cert.SerialNumber.Sign() <= 0 {
		return nil, fmt.Errorf("%w: certificate has a non-positive serial number", ErrImportInvalid)
	}

	if !cert.NotAfter.After(cert.NotBefore) {
		return nil, fmt.Errorf("%w: NotAfter (%s) is not after NotBefore (%s)", ErrImportInvalid, cert.NotAfter, cert.NotBefore)
	}

	ctx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()

	var out *ImportResult
	err = c.Storage.WithLock(ctx, subjectLockName(subject), func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		res, err := c.importCertificateLocked(ctx, subject, serialStr, cert, certPEM)
		if err != nil {
			return err
		}
		out = res
		return nil
	})
	return out, err
}

// importCertificateLocked performs the storage-mutating part of
// ImportCertificate. c.mu must be held by the caller.
func (c *CA) importCertificateLocked(ctx context.Context, subject, serialStr string, cert *x509.Certificate, certPEM []byte) (*ImportResult, error) {
	existingPEM, err := c.Storage.GetCert(ctx, subject)
	held := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("checking for an existing certificate for %s: %w", subject, err)
	}
	existing := parseCertPEM(existingPEM)
	stored := existing != nil && bytes.Equal(existing.Raw, cert.Raw)

	// An ordering pre-check: AppendInventoryRecord below is the authoritative,
	// race-safe one. This exists so that a request tripping both the
	// serial-conflict and active-certificate-conflict conditions reports
	// ErrSerialExists, matching the documented priority order.
	listed, err := c.Storage.SerialExists(ctx, serialStr)
	if err != nil {
		return nil, fmt.Errorf("failed to check serial uniqueness for %s: %w", subject, err)
	}

	switch {
	case stored && listed:
		// The exact same certificate again: accept with no further writes.
		return &ImportResult{
			Subject:   subject,
			Serial:    serialStr,
			NotBefore: cert.NotBefore,
			NotAfter:  cert.NotAfter,
			Imported:  false,
		}, nil
	case stored:
		// Stored without an entry, as a failure could leave one before #921.
		// The entry is all that is missing.
	case listed:
		// The entry is written first, so an import that then failed to store
		// the certificate left this. Anything else is a conflict.
		unfinished := false
		if !held {
			if unfinished, err = c.importUnfinishedLocked(ctx, subject, serialStr, cert); err != nil {
				return nil, err
			}
		}
		if !unfinished {
			return nil, fmt.Errorf("%w: serial %s", ErrSerialExists, serialStr)
		}
	default:
		// Active-certificate check / revoked eviction: blocks if a live cert
		// already exists for this subject, evicts it if revoked.
		if err := c.evictRevokedLocked(ctx, subject); err != nil {
			return nil, err
		}
	}

	// The entry before the certificate, and both whether or not the client is
	// still there, for the reasons issueLeafLocked gives.
	ctx, cancel := finishContext(ctx)
	defer cancel()
	if !listed {
		proj := certProjectionFor(cert, c.StatusFingerprintAlgorithms)
		inventoryEntry := storage.FormatInventoryLine(serialStr, cert.NotBefore, cert.NotAfter, subject)
		if err := c.Storage.AppendInventoryRecord(ctx, inventoryEntry, &proj); err != nil {
			if errors.Is(err, storage.ErrDuplicateSerial) {
				return nil, fmt.Errorf("%w: %v", ErrSerialExists, err)
			}
			return nil, fmt.Errorf("failed to update inventory for %s: %w", subject, err)
		}
	}

	// Update in-memory serial index for O(1) OCSP lookups.
	c.indexSerialLocked(serialStr, subject)

	if !stored {
		if err := c.Storage.SaveCert(ctx, subject, certPEM); err != nil {
			return nil, fmt.Errorf("failed to save imported cert for %s: serial %s %w; import it again to finish: %w",
				subject, serialStr, errRecordedNotStored, err)
		}
	}

	slog.Info("Certificate imported",
		"subject", subject,
		"serial", serialStr,
		"not_before", cert.NotBefore.Format(time.RFC3339),
		"not_after", cert.NotAfter.Format(time.RFC3339),
	)

	return &ImportResult{
		Subject:   subject,
		Serial:    serialStr,
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
		Imported:  true,
	}, nil
}

// importUnfinishedLocked reports whether the inventory entry with cert's serial
// is what an earlier import of cert for subject left when it could not store the
// certificate. The caller has found the serial listed and nothing stored for
// subject.
//
// SECURITY: a certificate that was cleaned leaves the same two facts behind, and
// importing it again would serve a revoked certificate, so the CRL is read afresh
// and a revoked serial is refused.
// NIST 800-53: IA-5(2) (PKI-Based Authentication)
func (c *CA) importUnfinishedLocked(ctx context.Context, subject, serialStr string, cert *x509.Certificate) (bool, error) {
	entries, err := c.Storage.InventoryEntries(ctx)
	if err != nil {
		return false, fmt.Errorf("reading the inventory entry for serial %s: %w", serialStr, err)
	}
	if !slices.Contains(entries, storage.InventoryEntry{
		Serial:    serialStr,
		NotBefore: cert.NotBefore.UTC().Format(storage.InventoryTimeFormat),
		NotAfter:  cert.NotAfter.UTC().Format(storage.InventoryTimeFormat),
		Subject:   subject,
	}) {
		return false, nil
	}
	if err := c.loadCRLCache(ctx); err != nil {
		return false, fmt.Errorf("checking whether serial %s is revoked: %w", serialStr, err)
	}
	return !c.revokedLocked(cert.SerialNumber), nil
}
