#!/bin/sh
# Copyright 2019-2026 by Nedim Sabic Sabic
# https://www.fibratus.io
# All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Builds the deb package from the binary that `make build` left behind.
#
# Usage: build.sh <version> <arch> <output directory>

set -eu
umask 022

version=$1
arch=$2
mkdir -p "$3"
out=$(cd "$3" && pwd)
here=$(cd "$(dirname "$0")" && pwd)

# A Windows checkout under WSL can't hold the file modes, so stage elsewhere.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root=$tmp/root
mkdir -p "$root/DEBIAN"

make -C "$here/../.." install DESTDIR="$root" PREFIX=/usr SYSCONFDIR=/etc
install -D -m 0644 "$here/copyright" "$root/usr/share/doc/fibratus/copyright"

cd "$root"
size=$(du -sk --apparent-size --exclude=DEBIAN . | cut -f1)
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" -e "s/@SIZE@/$size/" \
	"$here/control.in" > DEBIAN/control
find etc -type f -printf '/%p\n' | sort > DEBIAN/conffiles
find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums
install -m 0755 "$here/postinst" "$here/prerm" "$here/postrm" DEBIAN/

# The zstd default of Ubuntu can't be read by older versions of dpkg.
dpkg-deb --root-owner-group -Zxz --build . "$out/fibratus_${version}_${arch}.deb"
