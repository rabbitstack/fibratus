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

# The package is also built on Debian and Ubuntu, where rpm has neither the systemd
# macros nor the usual directories. That is why the paths and scripts are spelled out.

# The binary is already stripped.
%global debug_package %{nil}
%global __os_install_post %{nil}
# Version 6 of rpm would otherwise write a format that version 4 can't install.
%global _rpmformat 4

Name:     fibratus
Version:  %{fibratus_version}
Release:  1
Summary:  Adversary tradecraft detection, protection, and hunting
License:  Apache-2.0
URL:      https://www.fibratus.io
Vendor:   Fibratus

%description
Fibratus is a security sensor for realtime threat detection and protection.
It collects kernel telemetry through eBPF, evaluates it against detection
rules, and responds with alerts and actions.

%install
make -C "%{fibratus_source}" install DESTDIR="%{buildroot}" PREFIX=/usr SYSCONFDIR=/etc
install -D -m 0644 "%{fibratus_source}/LICENSE.MD" "%{buildroot}/usr/share/licenses/fibratus/LICENSE"

%files
%defattr(-,root,root,-)
/usr/bin/fibratus
/usr/lib/systemd/system/fibratus.service
%dir /usr/share/licenses/fibratus
%license /usr/share/licenses/fibratus/LICENSE
%dir /etc/fibratus
%dir /etc/fibratus/rules
%dir /etc/fibratus/rules/macros
%config(noreplace) /etc/fibratus/fibratus.yml
%config(noreplace) /etc/fibratus/rules/*.yml
%config(noreplace) /etc/fibratus/rules/macros/*.yml

# The first argument is the number of versions that remain installed.

%post
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || :
fi

%preun
if [ "$1" -eq 0 ] && command -v systemctl >/dev/null; then
	if [ -d /run/systemd/system ]; then
		systemctl disable --now fibratus.service || :
	else
		systemctl disable fibratus.service || :
	fi
fi

%postun
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || :
	# Only a sensor that is already running is restarted.
	if [ "$1" -ge 1 ]; then
		systemctl try-restart fibratus.service || :
	fi
fi
