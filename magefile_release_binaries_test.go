//go:build mage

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

package main

import (
	"bytes"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// -- one set of binaries in every artefact of a release --------------------------

var _ = Describe("verifyReleaseBuilds", func() {
	const toolchain = "go1.27.5"
	good := []byte(`# go build -o /ignored ./cmd/ignored
FROM golang:1.27.5@sha256:0000 AS builder
RUN go build -trimpath -ldflags="-s -w" -o /vx-cadno     ./cmd/vx-cadno/ && \
    go build -trimpath -ldflags="-s -w" -o /vx-cadno-ctl ./cmd/vx-cadno-ctl/
FROM alpine:3.25.1@sha256:0000
`)

	It("passes for the repository's own Dockerfiles", func() {
		Expect(verifyReleaseBuilds()).To(Succeed())
	})

	It("accepts a Dockerfile that builds what the tarballs hold", func() {
		Expect(verifyReleaseBuildsIn(good, toolchain)).To(Succeed())
	})

	DescribeTable("refuses one whose binaries would differ",
		func(old, replacement, want string) {
			bad := bytes.Replace(good, []byte(old), []byte(replacement), 1)
			Expect(bad).NotTo(Equal(good), "the fixture must actually have changed")
			Expect(verifyReleaseBuildsIn(bad, toolchain)).To(MatchError(ContainSubstring(want)))
		},
		Entry("another Go release", "golang:1.27.5", "golang:1.27.6",
			"builds with golang:1.27.6, but go.mod asks for go1.27.5"),
		Entry("unstripped", ` -ldflags="-s -w" -o /vx-cadno `, " -o /vx-cadno ", `builds vx-cadno with "-trimpath"`),
		Entry("partly stripped", `-ldflags="-s -w" -o /vx-cadno-ctl`, `-ldflags="-s" -o /vx-cadno-ctl`,
			`builds vx-cadno-ctl with "-trimpath -ldflags=\"-s\""`),
		Entry("an extra flag", "go build -trimpath", "go build -tags extra -trimpath", `with "-tags extra -trimpath`),
	)

	// A guard that cannot find what it checks must say so rather than pass.
	DescribeTable("refuses one it cannot read",
		func(old, replacement, want string) {
			bad := bytes.Replace(good, []byte(old), []byte(replacement), 1)
			Expect(bad).NotTo(Equal(good), "the fixture must actually have changed")
			Expect(verifyReleaseBuildsIn(bad, toolchain)).To(MatchError(ContainSubstring(want)))
		},
		Entry("no golang stage", "FROM golang:1.27.5@sha256:0000 AS builder", "FROM debian AS builder",
			"found 0 golang builder stages"),
		Entry("a build written another way", "-o /vx-cadno-ctl ./cmd/vx-cadno-ctl/", "./cmd/vx-cadno-ctl/",
			"found go build lines for [vx-cadno], not one each"),
		Entry("a later build it cannot parse", "FROM alpine:3.25.1@sha256:0000\n",
			"RUN cd /src && go build -o /vx-cadno\nFROM alpine:3.25.1@sha256:0000\n",
			"found go build lines for [vx-cadno vx-cadno-ctl], not one each"),
	)
})
