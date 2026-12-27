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

//go:build postgres_integration || mysql_integration

package storage

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// lossySQL returns the store that direct is open on, with cfg reaching it
// through proxy.
func lossySQL(direct *SQLBackend, proxy *lossyProxy, cfg SQLConfig) lossyStore {
	GinkgoHelper()
	b, err := NewSQLBackend(cfg)
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(b.Close)
	// The table marks the transaction, and its commit is what gets no reply.
	marks := []string{"puppet_ca_inventory", "COMMIT"}
	return lossyStore{proxy: proxy, svc: readyInventory(b), direct: direct, appendMarks: marks, pruneMarks: marks}
}
