#!/bin/sh
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
	echo "usage: $0 <runtime-root> <package-dir> [cc|base-nossl]" >&2
	exit 2
fi

runtime_root=$1
package_dir=$2
profile=${3-cc}

case "$profile" in
cc | base-nossl) ;;
*)
	echo "unsupported runtime package profile: $profile" >&2
	exit 2
	;;
esac

architecture=$(dpkg --print-architecture)
case "$architecture" in
amd64 | arm64) ;;
*)
	echo "unsupported runtime architecture: $architecture" >&2
	exit 1
	;;
esac

temporary=$(mktemp -d)
cleanup() {
	rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

# Install one fixed Debian package into the runtime root and record it under
# status.d, so image scanners report the overlaid version rather than the one
# the Distroless base carries.
# Arguments: package name, exact version, amd64 SHA-256, arm64 SHA-256.
install_package() {
	package=$1
	version=$2
	case "$architecture" in
	amd64) checksum=$3 ;;
	arm64) checksum=$4 ;;
	esac

	# Debian package file names leave out the version's epoch, which the
	# Version field checked below keeps.
	archive="${package_dir}/${package}_${version#*:}_${architecture}.deb"
	test -f "$archive" && test ! -L "$archive"
	test "$(dpkg-deb --field "$archive" Package)" = "$package"
	test "$(dpkg-deb --field "$archive" Version)" = "$version"
	test "$(dpkg-deb --field "$archive" Architecture)" = "$architecture"
	printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --strict
	mkdir -p "$runtime_root/var/lib/dpkg/status.d"
	dpkg-deb --control "$archive" "$temporary/$package"
	test -f "$temporary/$package/md5sums"
	dpkg-deb --extract "$archive" "$runtime_root"
	install -m 0644 \
		"$temporary/$package/md5sums" \
		"$runtime_root/var/lib/dpkg/status.d/${package}.md5sums"
	dpkg-deb --field "$archive" >"$runtime_root/var/lib/dpkg/status.d/${package}"
}

install_package libc6 2.41-12+deb13u5 \
	b59b0625cd1a791375d40dab23a4d5d3d0641e3d0a773501becdc3725b7f99cf \
	0966fc3da1a26cc57647c68b5736f791b6e7eb498173a7993f63b6c89b4ed4f5
case "$profile" in
cc)
	install_package libssl3t64 3.5.10-1~deb13u1 \
		0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031 \
		4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56
	install_package zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1 \
		8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb \
		0e41b3d7ad8ad7fcd36dd4d61ca91a70018478fc4af652e044f4be770784ddff
	install_package libzstd1 1.5.7+dfsg-1+deb13u1 \
		23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75 \
		ab5ad90f986b315bfa12be50f438aa3453e32da3b29540844d2d847800d2ce08
	;;
base-nossl)
	# Keep GCC's unwinder available to glibc and ordinary runtime callers.
	install_package gcc-14-base 14.2.0-19 \
		5b6825de4263824b78c4c51f6476414f3b4e89c2ab63e81dc8b9b5501e867cf6 \
		34ee90679b018c0e64234747a4c4c0ae6b7f63541115037465a8627c2dfbc594
	install_package libgcc-s1 14.2.0-19 \
		3c71917b490d1a17aed43196a2787a256ecf060526cdb20216a74bedc061b150 \
		1108bc87879833d6d9a145f22a4a15cddb34e065b4b5f4b97bee586adbac2851
	;;
esac
