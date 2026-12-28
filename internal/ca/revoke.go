// Copyright (C) 2026 Trevor Vaughan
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
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// Revoke serialises on the per-subject lock and then the cluster-wide "crl"
// lock, so a revocation neither overlaps an issuance for the same subject nor
// races another replica's CRL read-modify-write — two revocations that both
// read the same CRL and each append their own entry would clobber one another.
//
// It takes the per-subject lock first, as Clean does. Without it the renewal
// paths' re-check would still be a check-then-act: a revocation resolving the
// outgoing serial while the replacement is being minted is defeated exactly as
// one landing during the lock wait is, only over a shorter window. Holding the
// subject lock leaves a revocation two orderings against a renewal for the same
// subject, and both are answers rather than races — it commits first and the
// re-check refuses the renewal, or the renewal completes and the revocation
// then retires the serial that renewal issued.
//
// Either way it leaves the agent nothing usable: it revokes every unexpired
// certificate the inventory lists for the subject, and not only the newest (see
// revokeSubject). A renewal can leave its predecessor valid, on purpose under
// revoke_on_auto_renew=false or because the best-effort revoke after it failed,
// and that predecessor still authenticates, since admission tests the serial
// presented rather than whatever certificate is on disk. OpenVox Server's
// revoke-existing-certs! covers the same set.
//
// The cost is that a revocation now waits for an issuance already under way for
// that subject — the same trade Clean has always made, so DELETE
// /certificate_status has always paid it. Do not read that wait as short: a
// renewal holds the subject lock across its own acquisition of the cluster-wide
// CRL lock, and SaveRequest holds it across an autosign signature. Nor does
// LockTimeout bound it in the case that matters most, since WithLock's ctx
// covers only the other-process half of an acquisition (see its godoc).
//
// It does not bound that wait, but it is spent by it, so a wait longer than
// LockTimeout ends in a failure rather than a late commit — on every backend,
// just in two different places. Where there is a cross-node acquisition the
// revocation is rejected there, before any of the work below. Where there is
// not (SQLite, the filesystem) the lock is granted after the wait with the
// deadline already gone, so the first storage read in revokeSubject fails
// instead — and that one is counted into crlUpdateFailures, unlike the other,
// because a spent deadline is not fs.ErrNotExist. Those backends have one
// acquisition that can reject a spent deadline: a wait for another *process* on
// the host, which since #187 they coordinate with an flock. That refusal lands
// with the cross-node case, ahead of any CRL work, and is likewise uncounted. A revocation that fails is
// safe to retry either way: revokeSerialLocked short-circuits a serial already
// listed, so revocation is idempotent.
//
// Every issuance path waits on this lock, Generate included: GenerateWithOptions
// takes subject:<name> across its whole evict-and-issue sequence, so a
// server-side key generation on another replica is serialised against a
// revocation here rather than racing it. That closed issue #195, which this
// comment used to describe as the standing exception.
//
// Lock ordering: subject-lock (distributed) → CRL-lock (distributed) → c.mu,
// matching Clean, and no path takes those two in the other order. Callers must
// therefore not already hold the subject lock: those that do — Clean, the
// post-issue revokes in Renew, AutoRenew and RenewStored, and
// GenerateWithOptions' revoke of the certificate it replaces — reach
// revokeSubject or revokeSerialLocked directly rather than coming through here.
//
// revoked reports whether this call added any of subject's certificates to the
// CRL: it is false when they were all there already. It can be true beside an
// error, when some were revoked and another could not be found or recorded, so
// a caller counting revocations reads it first.
func (c *CA) Revoke(ctx context.Context, subject string) (revoked bool, err error) {
	if err := ValidateSubject(subject); err != nil {
		return false, err
	}

	ctx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()
	var out subjectRevocation
	err = c.Storage.WithLock(ctx, subjectLockName(subject), func() error {
		certPEM, readErr := c.Storage.GetCert(ctx, subject)
		err := c.revokeSubject(ctx, subject, certPEM, false, &out)
		if readErr == nil || errors.Is(readErr, fs.ErrNotExist) {
			return err
		}
		// The inventory normally lists it, but when it does not the certificate
		// is still valid, and success would say otherwise. The same goes for
		// answering that the subject is unknown.
		readErr = fmt.Errorf("the certificate stored for %s could not be read, "+
			"so it may still be valid: %w", subject, readErr)
		if err == nil || errors.Is(err, ErrSubjectUnknown) {
			return readErr
		}
		out.problems = append(out.problems, readErr)
		return err
	})
	out.log(subject)
	return len(out.added) > 0, err
}

// ErrSubjectUnknown is returned by Revoke for a subject the inventory has no
// entry for.
//
// The by-subject counterpart to ErrSerialUnknown, and a sentinel for the same
// reason: absence has to be distinguishable from failure at the API boundary,
// which answers it 404 rather than 503. It cannot be left to the caller to
// recognise fs.ErrNotExist, because every Backend.Get wraps that when a key is
// absent, so a missing CRL blob reaches the same caller carrying the same
// error — and a CA that has lost its CRL must not report the subject as
// unknown. This value is the one place that distinction is recorded.
//
// Worded for what was observed rather than for what it usually implies. The
// common case is a subject that was never issued, but it can also have a
// certificate in storage that the inventory has lost (see revokeSubject). "No
// certificate has been issued" would be false there.
// A blob backend can reach it without an issuance history too, when the inventory
// has gone missing along with its integrity MAC: that is
// indistinguishable here from an absent entry in a readable inventory. (With
// the MAC still present the missing blob fails verification instead and leaves
// by a different, counted branch, so it is the pair going together that lands
// here.) So the message does not claim an issuance history the CA cannot see.
var ErrSubjectUnknown = errors.New("no inventory entry for this subject")

// subjectRevocation is what one revokeSubject did, for its caller to log.
type subjectRevocation struct {
	// added holds the serials that were newly put on the CRL.
	added []string
	// recorded is the serial of the stored certificate when it had no inventory
	// entry and one was added, and empty otherwise.
	recorded string
	// unknownCause is the storage error behind an inventory with no entry for
	// the subject. It is unset when the revocation went ahead after all.
	unknownCause error
	// problems are failures that the returned error does not mention.
	problems []error
	// warnings are records made under the locks, to be written after them.
	warnings []deferredWarning
}

// deferredWarning is the message and attributes of a warning not yet logged.
type deferredWarning struct {
	msg  string
	args []any
}

// warn keeps a warning for log to write, with the subject added.
func (r *subjectRevocation) warn(msg string, args ...any) {
	r.warnings = append(r.warnings, deferredWarning{msg, args})
}

// log writes the records of one revocation.
//
// Callers MUST invoke this after releasing every lock, which is the whole
// reason revokeSubject does not log for itself. These records are written at
// the shipped verbosity, and writing them under c.mu would make the most common
// failure of the revoke endpoint, a mistyped certname, a process-wide
// serialisation point for every c.mu.RLock reader, including the
// IsRevokedSerial call on the authentication path. That is #197's finding about
// the OCSP responder (see the comment in ocsp.go), reached by a different
// route: there the expensive thing under the lock was a signature, here it is an
// io.Writer nobody can bound. Two warnings are still written under the locks,
// neither of which a request can bring about: markCertRevokedIndex's when a
// storage write fails, and readSuperseded's when the stored list is corrupt.
func (r *subjectRevocation) log(subject string) {
	for _, err := range r.problems {
		slog.Warn("Revoke: could not deal with every certificate for this subject",
			"subject", subject, "error", err)
	}
	for _, w := range r.warnings {
		slog.Warn(w.msg, append([]any{"subject", subject}, w.args...)...)
	}
	if r.recorded != "" {
		slog.Warn("The stored certificate had no inventory entry; added one so that it could be revoked",
			"subject", subject, "serial", r.recorded)
	}
	// SECURITY: a revocation is irreversible, and one request can now revoke
	// certificates the operator did not know of, so each is on record by serial.
	// NIST 800-53: AU-2 (Event Logging)
	for _, serial := range r.added {
		slog.Info("Certificate revoked", "subject", subject, "serial", serial)
	}
	if r.unknownCause != nil {
		// Logged here, and not wrapped into the error the caller returns: that
		// error is rendered into an HTTP response body, and the cause can name a
		// storage path. This arm moves no counter and answers 404, so without a
		// default-level line a lost inventory would be invisible in production:
		// every revoke would report the subject absent and nothing would say why.
		//
		// Info, not Warn. Verbosity 0 maps to LevelInfo, so this is in
		// production logs either way; what Warn would add is a second WARN for
		// every mistyped certname, beside the one each caller already emits, for
		// a client error the API answers 404. What the line adds over the
		// caller's is the cause, and that is worth something only on a blob
		// backend: there a lost inventory is a real *fs.PathError naming the
		// file, while an unlisted subject names no path. On the structured
		// backends the two states look the same. docs/api.md says as much to
		// operators, and sends them to the certificate index instead.
		slog.Info("No inventory entry for subject; revocation cannot proceed",
			"subject", subject, "error", r.unknownCause)
	}
}

// revokeSubject revokes every certificate held for subject, in one CRL update:
//
//   - each one the inventory lists that has not expired, and the newest even if
//     it has;
//   - each one on the pending-supersession list, which then leaves the list;
//   - certPEM, the certificate in storage (nil when there is none), if the CA
//     certificate signed it.
//
// It covers them all because each is a working credential until it is on the
// CRL. Revoking only the newest used to leave the certificate in use valid, and
// report success, whenever a later one had been issued without retiring it
// (#908). One that has expired is left out because every verifier refuses it
// already, and the CRL would only grow.
//
// The stored certificate is normally listed too. When it is not, the inventory
// was lost, or an issuance was interrupted before #921, when the certificate was
// stored first. Its entry is added before it is revoked: CleanupExpiredCerts drops an expired serial from
// the CRL only if the inventory lists it.
//
// deleting is set by Clean, which is about to delete the stored certificate and
// so must not return nil unless that one is on the CRL. Revoke leaves it in
// place, so a stored file that is not a certificate signed by the CA certificate
// is reported and passed over, and a subject with nothing listed is
// ErrSubjectUnknown whatever is stored.
//
// It does as much as it can. A certificate that cannot be found or recorded does
// not keep the others off the CRL, so out can list revocations beside an error.
//
// The caller must hold the subject lock and neither the CRL lock nor c.mu: this
// takes both. The inventory is read before the CRL lock, so that reading a large
// one holds up nobody else's revocation. No issuance for the subject can then
// add to it, because each takes the subject lock. The expiry cleanup, which does
// not, can still remove an entry; see mayHaveBeenPruned. The caller logs out once
// it has released the subject lock.
func (c *CA) revokeSubject(ctx context.Context, subject string, certPEM []byte, deleting bool, out *subjectRevocation) error {
	slog.Debug("Revoking certificates", "subject", subject)

	entries, listErr := c.Storage.EntriesForSubject(ctx, subject)

	return c.withCRLLockCounted(ctx, func() error {
		now := time.Now()
		if listErr == nil && mayHaveBeenPruned(entries, SerialFromPEM(certPEM), now) {
			entries, listErr = c.Storage.EntriesForSubject(ctx, subject)
		}
		var serials []string
		unknown := errors.Is(listErr, fs.ErrNotExist)
		switch {
		case listErr == nil:
			serials = revocableSerials(entries, now)
		case unknown:
			out.unknownCause = listErr
		default:
			// etcd and Redis read the whole inventory to list a subject, and
			// find its newest serial without doing so.
			if newest, err := c.Storage.LatestSerialForSubject(ctx, subject); err == nil {
				serials = []string{newest}
			}
		}

		c.mu.Lock()
		defer c.mu.Unlock()

		var errs []error // most important first
		if listErr != nil && !unknown {
			// Counted, as every inventory failure that stops a requested
			// revocation is: see revokeSerialCheckedLocked. Here rather than
			// above, so that a CRL lock that then refuses is not a second count.
			c.crlUpdateFailures.Add(1)
			errs = append(errs, fmt.Errorf("listing the certificates for subject %s: %w", subject, listErr))
		}

		numbers := make([]*big.Int, 0, len(serials)+1)
		for i, s := range serials {
			n, ok := parseSerial(s)
			switch {
			case ok:
				numbers = append(numbers, n)
			case i == len(serials)-1: // the newest
				c.crlUpdateFailures.Add(1)
				errs = append(errs, fmt.Errorf("malformed serial %q for subject %s", s, subject))
			default:
				out.problems = append(out.problems,
					fmt.Errorf("the inventory lists an older certificate with the malformed serial %q, "+
						"which cannot be revoked", s))
			}
		}

		stored, storedErr := c.storedForRevocationLocked(ctx, subject, certPEM, entries, listErr, deleting, out)
		if storedErr != nil {
			errs = append(errs, storedErr)
		}
		if stored != nil {
			numbers = append(numbers, stored)
			out.unknownCause = nil
		}

		pending, kept := c.pendingForSubjectLocked(ctx, subject, out)
		numbers = append(numbers, pending...)

		if len(numbers) > 0 {
			if err := c.revokeNumbersLocked(ctx, numbers, out); err != nil {
				if len(pending) > 0 {
					c.supersedeFailures.Add(1)
					out.warn("Revoke: could not retire the superseded certificates pending for this subject; "+
						"the sweep will retry them", "serials", distinctSerials(pending), "error", err)
				}
				errs = append([]error{fmt.Errorf("revoking %s for subject %s: %w",
					describeSerials(numbers), subject, err)}, errs...)
			} else if len(pending) > 0 {
				c.forgetPendingLocked(ctx, kept, out)
			}
		}

		if unknown && stored == nil && storedErr == nil {
			// The answer about the subject, whatever became of a superseded
			// certificate. Not joined with it: the API renders this error into a
			// response body, and the others can name a storage path.
			out.problems = append(out.problems, errs...)
			return fmt.Errorf("%w: %s", ErrSubjectUnknown, subject)
		}
		if len(errs) == 0 {
			return nil
		}
		out.problems = append(out.problems, errs[1:]...)
		return errs[0]
	})
}

// revocableSerials returns the serials of those entries that revoking their
// subject revokes: every one that has not expired by now, and the last, which is
// the newest, whether or not it has. An entry whose expiry cannot be read counts
// as unexpired.
func revocableSerials(entries []storage.InventoryEntry, now time.Time) []string {
	var serials []string
	for i, e := range entries {
		if entryExpired(e, now) && i != len(entries)-1 {
			continue
		}
		serials = append(serials, e.Serial)
	}
	return serials
}

// mayHaveBeenPruned reports whether entries, a subject's listing made before the
// CRL lock was held, has to be made again now that it is. CleanupExpiredCerts
// removes expired entries under that lock and drops their serials from the CRL.
// Revoking one of those would put it back with nothing left to remove it, so a
// listing that would have an expired serial revoked is not acted on: that is the
// newest, or stored, the serial of the certificate in storage (nil if none).
func mayHaveBeenPruned(entries []storage.InventoryEntry, stored *big.Int, now time.Time) bool {
	for i, e := range entries {
		if entryExpired(e, now) && (i == len(entries)-1 || stored != nil && sameSerial(e.Serial, stored)) {
			return true
		}
	}
	return false
}

// entryExpired reports whether e has expired by now. One whose expiry cannot be
// read has not.
func entryExpired(e storage.InventoryEntry, now time.Time) bool {
	notAfter, err := time.Parse(storage.InventoryTimeFormat, e.NotAfter)
	return err == nil && notAfter.Before(now)
}

// keptRemedy ends the error of a clean that keeps a stored certificate it cannot
// revoke. Repeating the clean fails the same way, so it names what can work. The
// restart comes first because a replica still holding a replaced CA certificate
// refuses good certificates issued since.
const keptRemedy = ". The stored file was kept; if restarting vx-cadno does not clear this, remove it from storage by hand"

// storedForRevocationLocked returns the serial of the certificate stored for
// subject, certPEM, if revokeSubject has to revoke it, adding its inventory
// entry when there is none. entries, listErr, deleting and out are
// revokeSubject's.
func (c *CA) storedForRevocationLocked(ctx context.Context, subject string, certPEM []byte,
	entries []storage.InventoryEntry, listErr error, deleting bool, out *subjectRevocation) (*big.Int, error) {
	unknown := errors.Is(listErr, fs.ErrNotExist)
	if certPEM == nil || unknown && !deleting {
		return nil, nil
	}
	serial := SerialFromPEM(certPEM)
	if serial == nil {
		switch {
		case unknown:
			return nil, fmt.Errorf("the stored certificate cannot be parsed, so its serial is not known: %w: %s%s",
				ErrSubjectUnknown, subject, keptRemedy)
		case !deleting:
			out.problems = append(out.problems, errors.New("the stored certificate cannot be parsed; "+
				"only the certificates on record were considered"))
		}
		return nil, nil // not a credential, and those on record are being revoked
	}
	for _, e := range entries {
		if sameSerial(e.Serial, serial) {
			return serial, nil
		}
	}

	// A serial means nothing on this CRL unless the CA certificate signed it:
	// it could be another subject's. This is also how a replica still holding a
	// replaced CA certificate sees a certificate issued since, so for Clean it
	// is an error rather than a certificate that needs no revoking.
	stored := serialHexStr(serial)
	entry, proj, err := c.recordOfSigned(certPEM, stored, subject)
	if err != nil {
		if deleting {
			return nil, fmt.Errorf("%w%s", err, keptRemedy)
		}
		out.problems = append(out.problems, err)
		return nil, nil
	}
	if listErr != nil && !unknown {
		// Revoked without an entry. An inventory that fails verification must
		// not be appended to, since on a blob backend that recomputes the MAC
		// over whatever is there and the tampering would no longer show. The
		// revocation fails, and repeating it adds the entry if there is none.
		return serial, nil
	}
	switch err := c.Storage.AppendInventoryRecord(ctx, entry, proj); {
	case err == nil:
		c.indexSerialLocked(stored, subject)
		out.recorded = stored
	case errors.Is(err, storage.ErrDuplicateSerial):
		// Listed after all, under another name.
	default:
		c.crlUpdateFailures.Add(1)
		return nil, fmt.Errorf("adding serial %s to the inventory: %w", stored, err)
	}
	return serial, nil
}

// recordOfSigned returns the inventory entry for the certificate in certPEM,
// whose serial is serial, or an error unless the CA certificate signed it.
func (c *CA) recordOfSigned(certPEM []byte, serial, subject string) (entry string, proj *storage.CertProjection, err error) {
	if cert := parseCertPEM(certPEM); cert != nil {
		if err := cert.CheckSignatureFrom(c.CACert); err != nil {
			return "", nil, fmt.Errorf("serial %s was not signed by the CA certificate, so it cannot be revoked: %w", serial, err)
		}
		p := certProjectionFor(cert, c.StatusFingerprintAlgorithms)
		return storage.FormatInventoryLine(serial, cert.NotBefore, cert.NotAfter, subject), &p, nil
	}
	// crypto/x509 refuses it, but its holder can still use it, so it has to be
	// revoked all the same (#893). Its entry gets no projection, as at startup.
	raw, err := verifyRawCert(certPEM, c.CACert)
	if err != nil {
		return "", nil, fmt.Errorf("serial %s could not be verified as signed by the CA certificate, "+
			"so it cannot be revoked: %w", serial, err)
	}
	return storage.FormatInventoryLine(serial, raw.notBefore, raw.notAfter, subject), nil, nil
}

// revokeNumbersLocked puts every serial in numbers on the CRL in one update and
// adds the new ones to out. The cluster CRL lock and c.mu must both be held.
func (c *CA) revokeNumbersLocked(ctx context.Context, numbers []*big.Int, out *subjectRevocation) error {
	revokedAt, added, err := c.appendCRLEntriesLocked(ctx, numbers)
	if err != nil {
		return err
	}
	out.added = append(out.added, added...)
	// Those already listed too: a repeated revocation may be exactly the case
	// where the CRL write landed and the index update did not.
	for serial, at := range revokedAt {
		c.markCertRevokedIndex(ctx, serial, at)
	}
	return nil
}

// describeSerials names numbers in an error, so that RevokeSerial can be used
// on them once the cause is fixed.
func describeSerials(numbers []*big.Int) string {
	return "serial " + strings.Join(distinctSerials(numbers), ", ")
}

// distinctSerials renders numbers as hex, each once.
func distinctSerials(numbers []*big.Int) []string {
	serials := make([]string, 0, len(numbers))
	for _, n := range numbers {
		if s := serialHexStr(n); !slices.Contains(serials, s) {
			serials = append(serials, s)
		}
	}
	return serials
}

// parseSerial parses a serial as the inventory or the pending-supersession list
// gives it.
func parseSerial(hex string) (*big.Int, bool) {
	canonical, err := storage.NormaliseSerial(hex)
	if err != nil {
		return nil, false
	}
	return new(big.Int).SetString(canonical, 16)
}

// sameSerial reports whether hex, as the inventory gives it, is serial.
func sameSerial(hex string, serial *big.Int) bool {
	n, ok := parseSerial(hex)
	return ok && n.Cmp(serial) == 0
}

// ErrSerialUnknown is returned by RevokeSerial for a serial no inventory entry
// carries. It is deliberately not overridable by force: a serial this CA has no
// record of issuing cannot be cleaned out of the CRL again, because
// CleanupExpiredCerts drops CRL entries only for serials it finds in the
// inventory. Admitting one would grow the CRL — served to every agent — by an
// entry with no expiry, forever.
var ErrSerialUnknown = errors.New("serial number not found in inventory")

// ErrSerialIsCurrent is returned by RevokeSerial when the serial is the one on
// the certificate currently stored for its subject — the live credential. To
// take that out of use an operator normally revokes the subject by name, so
// reaching it by serial is far more likely a mistyped digit than an intent, and
// the consequence (a working node loses its certificate) is the expensive
// direction to be wrong in. The two are not the same: by name revokes every
// certificate the subject holds, so the refusal has to say so.
var ErrSerialIsCurrent = errors.New("serial belongs to the certificate currently in use")

// ErrSerialStateUnknown is returned by RevokeSerial when the certificate stored
// for the serial's subject cannot be read, or is one crypto/x509 refuses and the
// CA certificate cannot be shown to have signed, so it cannot be shown that
// revoking the serial would not take a working credential out of circulation.
//
// It is separate from ErrSerialIsCurrent because the remedy differs and the
// operator cannot tell them apart otherwise: when storage is the cause, this one
// may clear on its own once storage is healthy, and forcing past it revokes without the guard ever having
// run. It carries no wrapped storage error — those name paths, and this value
// reaches the API response.
var ErrSerialStateUnknown = errors.New("cannot determine whether the serial is the certificate currently in use")

// RevokeSerial revokes one specific serial number, rather than every certificate
// a subject holds.
//
// Revocation is otherwise only ever by subject, and Revoke retires every
// certificate the subject holds. This is how to retire a superseded one that a
// failed supersession record left valid, while its replacement stays in use.
//
// force overrides the two live-certificate guards, and nothing else:
// ErrSerialIsCurrent, where the serial is demonstrably the one in circulation,
// and the fail-closed ErrSerialStateUnknown, where that could not be determined
// at all. It is the escape hatch for deliberately retiring a live certificate by
// serial — a compromise where the operator has the serial in hand and not the
// name. It does NOT admit a serial this CA never issued: ErrSerialUnknown is
// refused with or without it, for the reason given on that sentinel.
//
// Locking is the cluster-wide "crl" lock, then c.mu, so concurrent revocations
// on different replicas cannot clobber one another's CRL write. Revoke takes a
// per-subject lock outside that, which a revocation by serial has no subject to
// take: the serial is the identifier here precisely because the name covers
// other certificates too.
//
// The CRL lock goes through withCRLLockCounted, like every other revocation an
// operator asked for. supersedeReplacedAfter and ReconcileManaged's rollback take
// it directly, because theirs are best-effort revocations inside an operation
// that has its own outcome, and are counted as supersede failures instead. This
// one is the whole operation: it is the vx-cadno-ctl revoke --serial path, and the
// only way to retire a superseded certificate alone, which docs/api.md sends the
// operator here to do. A lock it could not take must move crl_update_failures
// rather than reaching a log line and nothing else.
//
// revoked reports whether this call added serial to the CRL: it is false when
// it was there already, which is not an error.
func (c *CA) RevokeSerial(ctx context.Context, serial string, force bool) (revoked bool, err error) {
	normalised, err := storage.NormaliseSerial(serial)
	if err != nil {
		return false, err
	}

	ctx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()
	err = c.withCRLLockCounted(ctx, func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		var err error
		revoked, err = c.revokeSerialCheckedLocked(ctx, normalised, force)
		return err
	})
	return revoked, err
}

// revokeSerialCheckedLocked is RevokeSerial's body: resolve the serial to a
// subject, refuse the live certificate unless forced, then revoke. serial must
// already be normalised. The cluster CRL lock and c.mu must both be held.
func (c *CA) revokeSerialCheckedLocked(ctx context.Context, serial string, force bool) (revoked bool, err error) {
	subject, err := c.Storage.SubjectForSerial(ctx, serial)
	if err != nil {
		// Same split as revokeSubject: a serial that was simply never issued is
		// operator error and is not counted, but an inventory read that *failed*
		// is a revocation that could not be recorded, which is what
		// crlUpdateFailures means. On a blob backend that includes an HMAC
		// verification failure — a tamper signal — because SubjectForSerial
		// verifies before scanning, as its by-subject twin does.
		if errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("%w: %s", ErrSerialUnknown, serial)
		}
		c.crlUpdateFailures.Add(1)
		return false, fmt.Errorf("looking up serial %s in inventory: %w", serial, err)
	}

	live, err := c.storedCertSerial(ctx, subject)
	switch {
	case err != nil:
		// Fail closed. The question this answers is "would revoking this serial
		// take a working credential out of circulation", and an unreadable
		// certificate is precisely the case where we cannot say it would not.
		// Deleted material reaches fs.ErrNotExist and is handled below; anything
		// else is an I/O or parse failure, and treating that as "not live" would
		// let the guard evaporate exactly when storage is unhealthy.
		if !errors.Is(err, fs.ErrNotExist) {
			if !force {
				// The underlying error names a storage path, and this value is
				// rendered into the API response, so it is logged rather than
				// wrapped. The message still has to be actionable on its own.
				slog.Warn("Refusing to revoke by serial: the stored certificate could not be read",
					"serial", serial, "subject", subject, "error", err)
				// Worded for both audiences: this reaches an HTTP response as
				// well as the CLI, so it names the operation and mentions the
				// flag only as a parenthetical, rather than telling an API
				// caller to pass a flag that is not in the contract.
				return false, fmt.Errorf("%w: the certificate stored for %s could not be read, or its signature "+
					"could not be verified, so it cannot be shown that serial %s is not the one in use. See the "+
					"vx-cadno log for the cause. If it is storage, retry once storage is healthy; otherwise "+
					"repeat the request with force set to revoke it without that check (vx-cadno-ctl: --force)",
					ErrSerialStateUnknown, subject, serial)
			}
			slog.Warn("Revoking by serial without confirming the stored certificate",
				"serial", serial, "subject", subject, "error", err)
		}
	case live == serial && !force:
		// As above: the same string is rendered into an HTTP response body and
		// printed by the CLI, so the remedy is named as an operation first.
		return false, fmt.Errorf("%w: %s is the certificate stored for %s; revoke that subject by name "+
			"to revoke every certificate it holds, or repeat the request with force set to revoke only this one "+
			"(vx-cadno-ctl: --certname %s, or --force)",
			ErrSerialIsCurrent, serial, subject, subject)
	case live == serial:
		slog.Warn("Revoking the certificate currently stored for a subject, by serial and forced",
			"serial", serial, "subject", subject)
	}

	slog.Debug("Revoking certificate by serial", "serial", serial, "subject", subject, "force", force)
	revoked, err = c.revokeSerialLocked(ctx, serial)
	if err != nil {
		return false, err
	}
	// force is on the durable record, not only the Debug line: it is the
	// difference between a revocation the guards cleared and one that overrode
	// them, and for a subject with no stored certificate the guard is a silent
	// no-op, so nothing else in the log would distinguish the two.
	slog.Info("Certificate revoked by serial", "serial", serial, "subject", subject, "force", force)
	return revoked, nil
}

// storedCertSerial returns the normalised serial of the certificate currently
// stored for subject, wrapping fs.ErrNotExist when no certificate is stored.
//
// It reads the stored certificate rather than asking LatestSerialForSubject
// because the two answer different questions. The inventory's newest row for a
// subject is the newest *issuance*; the stored certificate is the credential in
// circulation. They diverge after a clean (the inventory rows outlive the
// deleted blob) and while an issuance is only partly complete, and it is the
// second that this guard is about.
func (c *CA) storedCertSerial(ctx context.Context, subject string) (string, error) {
	certPEM, err := c.Storage.GetCert(ctx, subject)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", fmt.Errorf("stored certificate for %s is not valid PEM", subject)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		raw, rawErr := verifyRawCert(certPEM, c.CACert)
		if rawErr != nil {
			return "", fmt.Errorf("parsing stored certificate for %s: %w (verifying it as signed by the CA certificate: %w)", subject, err, rawErr)
		}
		return serialHexStr(raw.serial), nil
	}
	return serialHexStr(cert.SerialNumber), nil
}

// revokeSerialLocked adds serialStr to the CRL, unless it is already present.
// The cluster CRL lock and c.mu must both be held by the caller. added reports
// which it was, for a caller that counts revocations rather than attempts.
//
// Renew, AutoRenew, RenewStored, GenerateWithOptions and the managed-certificate
// rollback use it to revoke the exact certificate they are replacing or
// withdrawing. They must not go through revokeSubject, which would revoke the
// certificate they have just issued as well.
func (c *CA) revokeSerialLocked(ctx context.Context, serialStr string) (added bool, err error) {
	serialInt := new(big.Int)
	if _, ok := serialInt.SetString(serialStr, 16); !ok {
		c.crlUpdateFailures.Add(1)
		return false, fmt.Errorf("malformed serial %q", serialStr)
	}

	// 1. Load CRL. readStoredCRL counts its own failures now, so this path must
	// not add a second increment for the same event.
	stored, err := c.readStoredCRL(ctx)
	if err != nil {
		return false, err
	}

	// 2. Check for duplicate revocation: a serial that's already in the CRL
	// should not be appended again (prevents unbounded CRL growth on retries).
	for _, entry := range stored.own.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(serialInt) == 0 {
			slog.Debug("Certificate already revoked", "serial", serialStr)
			// Still project the state into the certificate index: a retried
			// revocation may be exactly the case where the CRL write landed
			// but the index update did not.
			c.markCertRevokedIndex(ctx, serialStr, entry.RevocationTime)
			return false, nil
		}
	}

	// 3. Append the new entry and re-sign. signCRLLocked counts its own
	// sign/write failures into crlUpdateFailures, so this path does not
	// double-count them.
	newRevoked := x509.RevocationListEntry{
		SerialNumber:   serialInt,
		RevocationTime: time.Now(),
	}

	revokedCerts := stored.own.RevokedCertificateEntries
	revokedCerts = append(revokedCerts, newRevoked)

	if err := c.signCRLLocked(ctx, stored, revokedCerts); err != nil {
		return false, err
	}

	// Project the revocation into the certificate index. The signed CRL just
	// written is the source of truth; the index column is a display cache of
	// it, so a failure here is logged, not propagated — the revocation has
	// already happened, and the startup index repair reconverges the column.
	c.markCertRevokedIndex(ctx, serialStr, newRevoked.RevocationTime)

	// Invalidate the cached OCSP response for this serial so the next query
	// returns the correct Revoked status instead of a stale Good response.
	// Use the same normalised key as the OCSP index (uppercase hex, no padding).
	c.evictOCSPLocked(serialHexStr(serialInt))

	return true, nil
}

// markCertRevokedIndex is the log-and-continue wrapper around
// StorageService.MarkCertRevoked used by the revocation paths.
func (c *CA) markCertRevokedIndex(ctx context.Context, serialStr string, at time.Time) {
	if err := c.Storage.MarkCertRevoked(ctx, serialStr, at); err != nil {
		slog.Warn("Failed to project revocation into certificate index",
			"serial", serialStr, "error", err)
	}
}

// IsRevokedSerial reports whether the given serial number appears in the
// current CRL.  Unlike IsRevoked, this checks the serial of the certificate
// directly rather than looking up whatever cert happens to be on disk for a
// given CN.  The caller should pass cert.SerialNumber from the certificate
// that is actually being evaluated (e.g. the TLS-presented peer certificate).
//
// Returns (false, err) when the CRL cannot be read or parsed; callers that use
// this result for an authentication decision should treat an error as a denial
// (fail-closed).
func (c *CA) IsRevokedSerial(ctx context.Context, serial *big.Int) (bool, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cachedCRL == nil {
		return false, fmt.Errorf("CRL not loaded")
	}
	return serialInCRL(c.cachedCRL, serial), nil
}

// serialInCRL reports whether serial appears among crl's revoked entries. The
// one definition of "is this certificate revoked according to this CRL" for
// every caller that needs only the yes or no — against the cached CRL or one
// freshly read from storage.
//
// Two callers deliberately keep their own loop, because a bool cannot carry
// what they need from the matched entry: ocsp.go's decideOCSPStatus wants the
// RevocationTime for the OCSP response, and revokeSerialLocked wants it to
// project into the certificate index. Change the predicate here and check
// those two.
//
// crl may not be nil; every caller guards that first, since a missing CRL is
// not "nothing is revoked" and each has its own answer for it.
func serialInCRL(crl *x509.RevocationList, serial *big.Int) bool {
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}

// IsRevoked checks whether the certificate for subject appears in the CRL.
// It looks up the cert currently on disk for subject and checks that cert's
// serial; it is suitable for display purposes (e.g. certificate status
// responses) but NOT for authentication decisions.  For auth, use
// IsRevokedSerial with the serial of the presented certificate instead.
// Returns false (not an error) if the subject has no signed cert.
//
// A certificate that cannot be read also answers false, so it is kept for specs
// only. Production code must read the certificate and use IsRevokedCert, or a
// storage failure reports a revoked certificate as good (#830).
func (c *CA) IsRevoked(ctx context.Context, subject string) bool {
	certPEM, err := c.Storage.GetCert(ctx, subject)
	if err != nil {
		return false
	}
	return c.IsRevokedCert(subject, certPEM)
}

// IsRevokedCert is IsRevoked for subject's certificate as already read from
// storage. Like it, it is for display and not for authentication decisions.
//
// It answers for a certificate crypto/x509 refuses to parse too, by its serial:
// see SerialFromPEM. A stored file with no serial to read answers false.
func (c *CA) IsRevokedCert(subject string, certPEM []byte) bool {
	serial := SerialFromPEM(certPEM)
	if serial == nil {
		return false
	}

	c.mu.RLock()
	crl := c.cachedCRL
	c.mu.RUnlock()

	if crl == nil {
		slog.Warn("IsRevoked: CRL not loaded, assuming not revoked (fail-open for display only)", "subject", subject)
		return false
	}

	return serialInCRL(crl, serial)
}
