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

# Builds the rpm package from the binary that `make build` left behind.
#
# Usage: build.sh <version> <arch> <output directory>

set -eu
umask 022

version=$1
case "$2" in
amd64) arch=x86_64 ;;
*) arch=$2 ;;
esac
mkdir -p "$3"
out=$(cd "$3" && pwd)
here=$(cd "$(dirname "$0")" && pwd)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

rpmbuild -bb --target "$arch-linux" \
	--define "_topdir $tmp" \
	--define "_rpmdir $out" \
	--define "_rpmfilename %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
	--define "fibratus_version $version" \
	--define "fibratus_source $(cd "$here/../.." && pwd)" \
	"$here/fibratus.spec"
