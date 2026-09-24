package bpf

import _ "embed"

//go:embed probe.o
var Probe []byte
