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

{
  lib,
  buildGo127Module,
  version ? "0.0.0",
}:

buildGo127Module {
  pname = "fibratus";
  inherit version;

  # The default filter drops object files, but the eBPF object is part of the sources.
  src = lib.cleanSourceWith {
    src = ../..;
    filter = path: type: lib.cleanSourceFilter path type || baseNameOf path == "probe.o";
  };
  # Has to be updated whenever go.mod changes. The build prints the new value.
  vendorHash = "sha256-MdqhDyuHMueNFXHtjkRMJDOsH3LI4L0stWxJ8+n4k1Y=";

  buildPhase = ''
    runHook preBuild
    make build VERSION=${version}
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    make install PREFIX=$out SYSCONFDIR=$out/etc
    runHook postInstall
  '';

  # The tests need procfs and more privileges than the sandbox grants.
  doCheck = false;

  meta = {
    description = "Adversary tradecraft detection, protection, and hunting";
    homepage = "https://www.fibratus.io";
    license = lib.licenses.asl20;
    mainProgram = "fibratus";
    platforms = [ "x86_64-linux" ];
  };
}
