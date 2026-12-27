#!/bin/bash
# Checks that vx-cadno and vx-cadno-ctl are byte-for-byte the same in every
# artefact of a release for one architecture: the tarball, the .deb, the .rpm
# and each container image (#364).
#
#   compare-binaries.sh ARCH DIST_DIR IMAGE...
#
# ARCH is amd64 or arm64, and DIST_DIR holds that architecture's tarball, .deb
# and .rpm. An IMAGE is a local image's name, or registry:REF to pull REF for
# ARCH whatever is held locally.
#
# packages.yml runs it on every pull request and push to main, against images
# built from the same checkout. release.yml runs it against the images the tag
# published, and publishes no release if it fails. An operator can run the same
# comparison with the commands in docs/installing.md#comparing-the-binaries.
#
# Comparing bytes is the point. `go version -m` cannot stand in for it: a
# -trimpath build does not record its -ldflags, so binaries built with
# different ones can carry the same build info.

set -euo pipefail

binaries=(vx-cadno vx-cadno-ctl)

die() {
    printf '::error::%s\n' "$*" >&2
    exit 1
}

if [[ $# -lt 3 ]]; then
    printf 'usage: %s amd64|arm64 DIST_DIR IMAGE...\n' "$0" >&2
    exit 2
fi
arch=$1
dist=$2
shift 2

case "$arch" in
    amd64) rpm_arch=x86_64 ;;
    arm64) rpm_arch=aarch64 ;;
    *) die "unknown architecture '$arch'; expected amd64 or arm64" ;;
esac

work=$(mktemp -d)
container=
cleanup() {
    [[ -z $container ]] || docker rm -f "$container" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

# only_file sets $file to the one file matching a glob. None, or several, means
# the comparison would cover less than it claims.
only_file() {
    local matches
    shopt -s nullglob
    # shellcheck disable=SC2206 # the glob is meant to expand
    matches=($1)
    shopt -u nullglob
    [[ ${#matches[@]} -eq 1 ]] || die "expected one file matching $1, found ${#matches[@]}"
    file=${matches[0]}
}

# create_container sets $container to a new container from an image, which is
# never started. GHCR has reported an image missing just after accepting it
# (#855), and a failure here stops a release, so a pull gets a minute.
create_container() {
    local attempts=1 create=(docker create --platform "linux/$arch")
    if [[ $1 == registry:* ]]; then
        attempts=7
        create+=(--pull always)
    fi
    until container=$("${create[@]}" "${1#registry:}"); do
        attempts=$((attempts - 1))
        [[ $attempts -gt 0 ]] || die "could not create a container from $1"
        sleep 10
    done
}

names=()
# collect NAME DIR records the two binaries found in DIR.
collect() {
    local bin
    for bin in "${binaries[@]}"; do
        [[ -s $2/$bin ]] || die "$1 holds no $bin"
    done
    mkdir -p "$work/${#names[@]}"
    for bin in "${binaries[@]}"; do
        mv -- "$2/$bin" "$work/${#names[@]}/$bin"
    done
    names+=("$1")
}

only_file "$dist/vx-cadno_*_linux_${arch}.tar.gz"
mkdir "$work/tar"
tar -xzf "$file" -C "$work/tar"
collect "${file##*/}" "$work/tar"

only_file "$dist/vx-cadno_*_${arch}.deb"
mkdir "$work/deb"
dpkg-deb -x "$file" "$work/deb"
collect "${file##*/}" "$work/deb/usr/bin"

only_file "$dist/vx-cadno-*.${rpm_arch}.rpm"
mkdir "$work/rpm"
rpm2cpio "$file" >"$work/rpm.cpio"
(cd "$work/rpm" && cpio -idm --quiet <"$work/rpm.cpio")
collect "${file##*/}" "$work/rpm/usr/bin"

for image in "$@"; do
    create_container "$image"
    mkdir "$work/image"
    for bin in "${binaries[@]}"; do
        docker cp -q "$container:/usr/local/bin/$bin" "$work/image/$bin" || die "$image holds no $bin"
    done
    docker rm -f "$container" >/dev/null
    container=
    collect "${image#registry:}" "$work/image"
    rm -r "$work/image"
done

failed=0
for bin in "${binaries[@]}"; do
    printf '%s (linux/%s)\n' "$bin" "$arch"
    for i in "${!names[@]}"; do
        sum=$(sha256sum <"$work/$i/$bin")
        printf '  %s  %s\n' "${sum%% *}" "${names[$i]}"
        if ! cmp -s "$work/0/$bin" "$work/$i/$bin"; then
            printf '::error::%s for %s differs between %s and %s\n' "$bin" "$arch" "${names[0]}" "${names[$i]}" >&2
            failed=1
        fi
    done
done
if [[ $failed -ne 0 ]]; then
    printf 'Every one must be built from the same commit, with the same Go release and the flags in releaseBuildFlags (magefile.go).\n' >&2
    exit 1
fi
printf 'ok: both binaries are identical in all %d linux/%s artefacts\n' "${#names[@]}" "$arch"
