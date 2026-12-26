//go:build linux

/*
 * Copyright 2026 by Nedim Sabic Sabic
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package probes

import "github.com/rabbitstack/fibratus/internal/ebpf"

// DNS is the type of the event that reports a DNS lookup. The other types are the numbers
// of syscalls, but no particular one is behind a lookup. It mirrors EVT_DNS in the C
// source.
const DNS uint16 = 1024

// ExpireLookups reports the lookups that have waited too long for a reply. The manager
// has to run it every now and then.
var ExpireLookups = pair("dns_expire_lookups")

// dnsHooks are the functions that attach to a control group. The ones that see where a
// socket is pointed at come first, so they know more about the packets that follow.
var dnsHooks = []string{
	"dns_connect4", "dns_connect6", "dns_sendmsg4", "dns_sendmsg6", "dns_ingress", "dns_egress",
}

func dnsProbes() []*ebpf.Probe {
	probes := []*ebpf.Probe{hook(ExpireLookups.EBPFFuncName)}
	for _, fn := range dnsHooks {
		probes = append(probes, hook(fn))
	}
	return probes
}

func dnsSelectors() []ebpf.ProbesSelector {
	return []ebpf.ProbesSelector{allOf(dnsHooks...)}
}
