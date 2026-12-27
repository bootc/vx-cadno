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
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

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

var _ = Describe("verifyBinaryComparison", func() {
	pkg := []byte(`
jobs:
  compare:
    strategy:
      matrix:
        include:
          - arch: amd64
          - arch: arm64
    steps:
      - run: |
          for dockerfile in Dockerfile.*; do
            images+=("$dockerfile")
          done
          test/release/compare-binaries.sh "$ARCH" dist "${images[@]}"
`)
	rel := []byte(`
jobs:
  compare:
    steps:
      - run: |
          for dockerfile in Dockerfile.*; do
            images+=("$dockerfile")
          done
          for arch in amd64 arm64; do
            test/release/compare-binaries.sh "$arch" dist "${images[@]}"
          done
  release:
    needs: [build, package, compare]
`)

	It("passes for the repository's own workflows", func() {
		Expect(verifyBinaryComparison()).To(Succeed())
	})

	It("accepts workflows that compare every packaged architecture", func() {
		Expect(verifyBinaryComparisonIn(pkg, rel, packagedDistVariants())).To(Succeed())
	})

	It("accepts a release that needs only the comparison", func() {
		only := bytes.Replace(rel, []byte("needs: [build, package, compare]"), []byte("needs: compare"), 1)
		Expect(only).NotTo(Equal(rel), "the fixture must actually have changed")
		Expect(verifyBinaryComparisonIn(pkg, only, packagedDistVariants())).To(Succeed())
	})

	DescribeTable("refuses a comparison that was dropped, narrowed or need not pass",
		func(inRelease bool, old, replacement, want string) {
			p, r := pkg, rel
			target := &p
			if inRelease {
				target = &r
			}
			bad := bytes.Replace(*target, []byte(old), []byte(replacement), 1)
			Expect(bad).NotTo(Equal(*target), "the fixture must actually have changed")
			*target = bad
			Expect(verifyBinaryComparisonIn(p, r, packagedDistVariants())).To(MatchError(ContainSubstring(want)))
		},
		Entry("no job in CI", false, "  compare:", "  other:", `packages.yml: job "compare" not found`),
		Entry("the CI job runs something else", false, "test/release/compare-binaries.sh", "true",
			"packages.yml: the compare job does not run test/release/compare-binaries.sh"),
		Entry("the CI job only mentions the script", false, "test/release", "# test/release",
			"packages.yml: the compare job does not run"),
		Entry("an architecture missing from CI", false, "          - arch: arm64\n", "",
			"packages.yml: the compare job compares architectures [amd64]"),
		Entry("no job in the release", true, "  compare:\n", "  other:\n", `release.yml: job "compare" not found`),
		Entry("an architecture missing from the release", true, "in amd64 arm64;", "in amd64;",
			"release.yml: the compare job compares architectures [amd64]"),
		Entry("a release that does not wait for it", true, ", compare]", "]",
			"release.yml: the release job does not need the compare job"),
		Entry("CI names its images", false, "in Dockerfile.*;", "in Dockerfile.alpine;",
			`packages.yml: the compare job does not contain "for dockerfile in Dockerfile.*; do"`),
		Entry("CI passes only one image", false, "${images[@]}", "${images[0]}",
			`packages.yml: the compare job does not contain "\"${images[@]}\""`),
		Entry("the release names its images", true, "in Dockerfile.*;", "in Dockerfile.alpine;",
			`release.yml: the compare job does not contain "for dockerfile in Dockerfile.*; do"`),
		Entry("the release passes only one image", true, "${images[@]}", "${images[0]}",
			`release.yml: the compare job does not contain "\"${images[@]}\""`),
		Entry("a CI step that may fail", false, "      - run: |\n", "      - continue-on-error: true\n        run: |\n",
			"packages.yml: the compare job or one of its steps sets continue-on-error"),
		Entry("a CI step that may be skipped", false, "      - run: |\n", "      - if: false\n        run: |\n",
			"packages.yml: the compare job or one of its steps has an if:"),
		Entry("a release job that may fail", true, "    steps:\n", "    continue-on-error: true\n    steps:\n",
			"release.yml: the compare job or one of its steps sets continue-on-error"),
		Entry("a release step that may fail", true, "      - run: |\n", "      - continue-on-error: true\n        run: |\n",
			"release.yml: the compare job or one of its steps sets continue-on-error"),
		Entry("a release job that may be skipped", true, "    steps:\n", "    if: false\n    steps:\n",
			"release.yml: the compare job or one of its steps has an if:"),
		Entry("a release that publishes after a failure", true, "  release:\n", "  release:\n    if: always()\n",
			`release.yml: the release job has condition "always()"`),
	)
})

var _ = Describe("verifyComparedBinaries", func() {
	good := []byte("set -euo pipefail\n\nbinaries=(vx-cadno vx-cadno-ctl)\n")

	It("passes for the repository's own script", func() {
		Expect(verifyComparedBinaries()).To(Succeed())
	})

	It("accepts a script that compares every shipped binary", func() {
		Expect(verifyComparedBinariesIn(good, []string{"vx-cadno", "vx-cadno-ctl"})).To(Succeed())
	})

	It("refuses one that leaves out a binary added since", func() {
		Expect(verifyComparedBinariesIn(good, []string{"vx-cadno", "vx-cadno-ctl", "vx-cadno-new"})).To(
			MatchError(ContainSubstring("compares [vx-cadno vx-cadno-ctl], but distBinaries() in magefile.go is " +
				"[vx-cadno vx-cadno-ctl vx-cadno-new]")))
	})

	It("refuses one whose list it cannot find", func() {
		Expect(verifyComparedBinariesIn([]byte("bins=(vx-cadno vx-cadno-ctl)\n"), distBinaries())).To(
			MatchError(ContainSubstring("compare-binaries.sh: no line matches")))
	})
})

var _ = Describe("verifyDockerfilesPublished", func() {
	good := `
        run: |
          variants='[
            {"name": "one", "dockerfile": "Dockerfile.one", "suffix": "", "alias": "-one"},
            {"name": "two", "dockerfile": "Dockerfile.two", "suffix": "-two"}
          ]'
`
	files := []string{"Dockerfile.one", "Dockerfile.two"}

	It("passes for the repository's own Dockerfiles", func() {
		Expect(verifyDockerfilesPublished()).To(Succeed())
	})

	It("accepts a variant for each Dockerfile, listed in any order", func() {
		Expect(verifyDockerfilesPublishedIn([]byte(good), files)).To(Succeed())
		Expect(verifyDockerfilesPublishedIn([]byte(good), []string{"Dockerfile.two", "Dockerfile.one"})).To(Succeed())
	})

	It("refuses a Dockerfile with no published variant", func() {
		Expect(verifyDockerfilesPublishedIn([]byte(good), append([]string{"Dockerfile.dev"}, files...))).To(
			MatchError(ContainSubstring("the repository root holds [Dockerfile.dev Dockerfile.one Dockerfile.two], " +
				"but container-images.yml publishes images from [Dockerfile.one Dockerfile.two]")))
	})

	It("refuses a variant that is not named after its Dockerfile", func() {
		renamed := strings.Replace(good, `"name": "two"`, `"name": "deux"`, 1)
		Expect(verifyDockerfilesPublishedIn([]byte(renamed), files)).To(
			MatchError(ContainSubstring(`variant "deux" is built from Dockerfile.two, not Dockerfile.deux`)))
	})

	DescribeTable("refuses a list it cannot read",
		func(old, replacement, want string) {
			bad := strings.Replace(good, old, replacement, 1)
			Expect(bad).NotTo(Equal(good), "the fixture must actually have changed")
			Expect(verifyDockerfilesPublishedIn([]byte(bad), files)).To(MatchError(ContainSubstring(want)))
		},
		Entry("moved", "variants='[", "VARIANTS='[", "container-images.yml: nothing matches"),
		Entry("not JSON", `"name": "one",`, `"name": "one"`, "container-images.yml: its list of variants:"),
	)
})

// The script's own behaviour, with dpkg-deb, rpm2cpio, cpio and docker stubbed:
// the real ones run in packages.yml's compare job, which only ever takes the
// passing branch.
var _ = Describe("compare-binaries.sh", func() {
	var dir, dist string

	// Each stub unpacks a directory: <artefact>.d for a package, and
	// images/<name> for an image.
	stubs := map[string]string{
		"dpkg-deb": `cp -R "$2.d/." "$3"`,
		"rpm2cpio": `printf '%s' "$1.d"`,
		"cpio":     `cp -R "$(cat)/." .`,
		"sleep":    `echo "sleep $*" >> "$STUB_DIR/docker.log"`,
		// create fails while refusals, a file of one byte per refusal, lasts.
		"docker": `echo "$*" >> "$STUB_DIR/docker.log"
case "$1" in
  create)
    if [[ -s $STUB_DIR/refusals ]]; then
      left=$(cat "$STUB_DIR/refusals"); printf '%s' "${left#?}" > "$STUB_DIR/refusals"
      echo "manifest unknown" >&2; exit 1
    fi
    for a; do ref=$a; done; echo "$ref" ;;
  cp) cp "$STUB_DIR/images/${3%%:*}/${3##*/}" "$4" ;;
esac`,
	}
	write := func(path, content string) {
		GinkgoHelper()
		Expect(os.MkdirAll(filepath.Dir(path), 0o755)).To(Succeed())
		Expect(os.WriteFile(path, []byte(content), 0o755)).To(Succeed())
	}
	run := func(args ...string) (string, error) {
		cmd := exec.Command(compareBinariesScript, args...)
		cmd.Env = append(os.Environ(), "STUB_DIR="+dir,
			"PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	debBin := func(bin string) string {
		return filepath.Join(dist, "vx-cadno_1.0.0~beta2-1_amd64.deb.d", "usr", "bin", bin)
	}
	rpmBin := func(bin string) string {
		return filepath.Join(dist, "vx-cadno-1.0.0~beta2-1.x86_64.rpm.d", "usr", "bin", bin)
	}

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
		dist = filepath.Join(dir, "dist")
		for name, body := range stubs {
			write(filepath.Join(dir, "bin", name), "#!/bin/bash\nset -e\n"+body+"\n")
		}
		src := filepath.Join(dir, "src")
		for _, bin := range distBinaries() {
			write(filepath.Join(src, bin), bin+" bytes")
			write(debBin(bin), bin+" bytes")
			write(rpmBin(bin), bin+" bytes")
			for _, image := range []string{"distroless", "alpine"} {
				write(filepath.Join(dir, "images", image, bin), bin+" bytes")
			}
		}
		write(filepath.Join(dist, "vx-cadno_1.0.0~beta2-1_amd64.deb"), "")
		write(filepath.Join(dist, "vx-cadno-1.0.0~beta2-1.x86_64.rpm"), "")
		var entries []archiveEntry
		for _, bin := range distBinaries() {
			entries = append(entries, archiveEntry{name: bin, mode: 0o755})
		}
		// Both, because a release's dist/ holds the FIPS tarball as well, and
		// it is not one of the artefacts compared.
		for _, variant := range []string{"linux_amd64", "linux_amd64_fips"} {
			Expect(createTarGz(filepath.Join(dist, distArchiveName("1.0.0-beta2", variant)), src, entries)).To(Succeed())
		}
	})

	It("passes when every artefact holds the same binaries", func() {
		out, err := run("amd64", dist, "distroless", "alpine")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("identical in all 5 linux/amd64 artefacts"))
	})

	DescribeTable("fails, naming the artefact, when one differs",
		func(path func() string, bin, artefact string) {
			write(path(), "other bytes")
			out, err := run("amd64", dist, "distroless", "alpine")
			Expect(err).To(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("::error::" + bin +
				" for amd64 differs between vx-cadno_1.0.0-beta2_linux_amd64.tar.gz and " + artefact))
			Expect(out).NotTo(ContainSubstring("ok: both"))
		},
		Entry("the deb", func() string { return debBin("vx-cadno") }, "vx-cadno", "vx-cadno_1.0.0~beta2-1_amd64.deb"),
		Entry("the rpm", func() string { return rpmBin("vx-cadno-ctl") }, "vx-cadno-ctl",
			"vx-cadno-1.0.0~beta2-1.x86_64.rpm"),
		Entry("the first image", func() string { return filepath.Join(dir, "images", "distroless", "vx-cadno-ctl") },
			"vx-cadno-ctl", "distroless"),
		Entry("the last image", func() string { return filepath.Join(dir, "images", "alpine", "vx-cadno") },
			"vx-cadno", "alpine"),
	)

	DescribeTable("fails when an artefact it should compare is not there",
		func(remove func() string, want string) {
			Expect(os.RemoveAll(remove())).To(Succeed())
			out, err := run("amd64", dist, "distroless", "alpine")
			Expect(err).To(HaveOccurred(), out)
			Expect(out).To(ContainSubstring(want))
		},
		Entry("the tarball", func() string { return filepath.Join(dist, "vx-cadno_1.0.0-beta2_linux_amd64.tar.gz") },
			"_linux_amd64.tar.gz, found 0"),
		Entry("the deb", func() string { return filepath.Join(dist, "vx-cadno_1.0.0~beta2-1_amd64.deb") },
			"_amd64.deb, found 0"),
		Entry("the rpm", func() string { return filepath.Join(dist, "vx-cadno-1.0.0~beta2-1.x86_64.rpm") },
			".x86_64.rpm, found 0"),
		Entry("a binary in the rpm", func() string { return rpmBin("vx-cadno-ctl") }, "holds no vx-cadno-ctl"),
		Entry("a binary in an image", func() string { return filepath.Join(dir, "images", "alpine", "vx-cadno") },
			"alpine holds no vx-cadno"),
	)

	DescribeTable("fails when several files could be the artefact",
		func(extra, want string) {
			write(filepath.Join(dist, extra), "")
			out, err := run("amd64", dist, "distroless", "alpine")
			Expect(err).To(HaveOccurred(), out)
			Expect(out).To(ContainSubstring(want))
		},
		Entry("the tarball", "vx-cadno_1.0.0-beta1_linux_amd64.tar.gz", "_linux_amd64.tar.gz, found 2"),
		Entry("the deb", "vx-cadno_1.0.0~beta1-1_amd64.deb", "_amd64.deb, found 2"),
		Entry("the rpm", "vx-cadno-1.0.0~beta1-1.x86_64.rpm", ".x86_64.rpm, found 2"),
	)

	It("refuses an architecture it does not know", func() {
		out, err := run("riscv64", dist, "distroless")
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("unknown architecture 'riscv64'"))
	})

	It("refuses to run without an image to compare", func() {
		out, err := run("amd64", dist)
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("usage:"))
	})

	// A tag's index covers both architectures, and docker keeps whichever was
	// pulled last, so the second architecture must not reuse the first's.
	It("pulls a registry image for the architecture asked for, and not a local one", func() {
		_, err := run("amd64", dist, "distroless", "registry:alpine")
		Expect(err).NotTo(HaveOccurred())
		log, err := os.ReadFile(filepath.Join(dir, "docker.log"))
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.Split(string(log), "\n")).To(ContainElements(
			"create --platform linux/amd64 distroless",
			"create --platform linux/amd64 --pull always alpine"))
	})

	Describe("when no container can be created from an image", func() {
		refuse := func(times int) { write(filepath.Join(dir, "refusals"), strings.Repeat("x", times)) }
		sleeps := func() int {
			GinkgoHelper()
			log, err := os.ReadFile(filepath.Join(dir, "docker.log"))
			Expect(err).NotTo(HaveOccurred())
			return strings.Count(string(log), "sleep 10\n")
		}

		It("tries a pull again, so one registry error does not stop a release", func() {
			refuse(6)
			out, err := run("amd64", dist, "registry:distroless", "registry:alpine")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("identical in all 5"))
			Expect(sleeps()).To(Equal(6))
		})

		It("gives up on a pull after a minute, naming the image", func() {
			refuse(7)
			out, err := run("amd64", dist, "registry:distroless", "registry:alpine")
			Expect(err).To(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("could not create a container from registry:distroless"))
			Expect(sleeps()).To(Equal(6))
		})

		It("does not retry a local image, which will not appear by waiting", func() {
			refuse(1)
			out, err := run("amd64", dist, "distroless", "alpine")
			Expect(err).To(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("could not create a container from distroless"))
			Expect(sleeps()).To(BeZero())
		})
	})
})

// The step that runs the comparison in each workflow, taken from the workflow
// itself, with docker, sleep and the script stubbed. release.yml's otherwise
// runs for the first time on a tag, and no reading of the text can show that a
// failed comparison fails the step.
var _ = Describe("the workflows' comparison steps", func() {
	var dir string

	// runStep runs a workflow's step with old replaced by replacement.
	runStep := func(workflow, old, replacement string, env ...string) (string, error) {
		GinkgoHelper()
		src, err := os.ReadFile(filepath.Join(".github", "workflows", workflow))
		Expect(err).NotTo(HaveOccurred())
		steps, err := workflowJobSteps(src, "compare")
		Expect(err).NotTo(HaveOccurred())
		steps = slices.DeleteFunc(steps, func(s string) bool { return !strings.Contains(s, compareBinariesScript) })
		Expect(steps).To(HaveLen(1), "the compare job must have one step that runs the script")
		Expect(steps[0]).To(ContainSubstring(old))
		cmd := exec.Command("bash", "-e", "-c", strings.Replace(steps[0], old, replacement, 1))
		cmd.Dir = dir
		cmd.Env = specEnv(append(env, "ARCH=amd64", "GITHUB_REPOSITORY=VoxPupuli/vx-cadno", "GITHUB_REF_NAME=v9.9.9",
			"PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	calls := func() []string {
		GinkgoHelper()
		log, err := os.ReadFile(filepath.Join(dir, "calls.log"))
		Expect(err).NotTo(HaveOccurred())
		return strings.Split(strings.TrimSpace(string(log)), "\n")
	}

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
		for name, content := range map[string]string{
			"Dockerfile.one": "",
			"Dockerfile.two": "",
			"bin/sleep":      "#!/bin/bash\necho \"sleep $*\" >> calls.log\n",
			// A lookup fails while missing, a file of one byte per failure, lasts.
			"bin/docker": `#!/bin/bash
echo "docker $*" >> calls.log
if [[ $1 == buildx && -s missing ]]; then
  left=$(cat missing); printf '%s' "${left#?}" > missing
  echo "manifest unknown" >&2; exit 1
fi
`,
			compareBinariesScript: "#!/bin/bash\necho \"compare $*\" >> calls.log\n[[ $1 != \"$DIFFERS\" ]]\n",
		} {
			path := filepath.Join(dir, filepath.FromSlash(name))
			Expect(os.MkdirAll(filepath.Dir(path), 0o755)).To(Succeed())
			Expect(os.WriteFile(path, []byte(content), 0o755)).To(Succeed())
		}
	})

	It("compares both architectures with every image the tag published", func() {
		out, err := runStep("release.yml", "", "")
		Expect(err).NotTo(HaveOccurred(), out)
		const image = "ghcr.io/voxpupuli/vx-cadno:9.9.9-"
		Expect(calls()).To(Equal([]string{
			"docker buildx imagetools inspect " + image + "one",
			"docker buildx imagetools inspect " + image + "two",
			"compare amd64 dist registry:" + image + "one registry:" + image + "two",
			"compare arm64 dist registry:" + image + "one registry:" + image + "two",
		}))
	})

	It("waits for an image that is not there yet", func() {
		Expect(os.WriteFile(filepath.Join(dir, "missing"), []byte("xx"), 0o644)).To(Succeed())
		out, err := runStep("release.yml", "", "")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(calls()).To(HaveLen(4+2*2), "two failed lookups, each followed by a sleep")
		Expect(calls()).To(ContainElement("sleep 30"))
		Expect(calls()).To(ContainElement(HavePrefix("compare arm64 ")))
	})

	It("gives up at the deadline, naming the image and comparing nothing", func() {
		Expect(os.WriteFile(filepath.Join(dir, "missing"), []byte("x"), 0o644)).To(Succeed())
		out, err := runStep("release.yml", "SECONDS + 1800", "SECONDS + 0")
		Expect(err).To(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("manifest unknown"))
		Expect(out).To(ContainSubstring("::error::ghcr.io/voxpupuli/vx-cadno:9.9.9-one did not appear within 30 minutes"))
		Expect(calls()).NotTo(ContainElement(HavePrefix("compare ")))
	})

	It("compares an image built from every Dockerfile in CI", func() {
		out, err := runStep("packages.yml", "", "")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(calls()).To(Equal([]string{
			"docker build -f Dockerfile.one -t vx-cadno:compare-one .",
			"docker build -f Dockerfile.two -t vx-cadno:compare-two .",
			"compare amd64 dist vx-cadno:compare-one vx-cadno:compare-two",
		}))
	})

	DescribeTable("fail when the comparison does",
		func(workflow, arch string) {
			out, err := runStep(workflow, "", "", "DIFFERS="+arch)
			Expect(err).To(HaveOccurred(), out)
			Expect(calls()).To(ContainElement(HavePrefix("compare " + arch + " ")))
		},
		Entry("in CI", "packages.yml", "amd64"),
		Entry("in the release, for amd64", "release.yml", "amd64"),
		Entry("in the release, for arm64", "release.yml", "arm64"),
	)
})
