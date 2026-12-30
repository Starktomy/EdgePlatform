package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSeccompFilterLayout(t *testing.T) {
	if got := seccompFilter("riscv64"); got != nil {
		t.Fatalf("expected nil for unsupported arch, got %v", got)
	}
	for goarch, spec := range seccompArchSpecs {
		insns := seccompFilter(goarch)
		if len(insns) != 5+len(spec.blocked) {
			t.Fatalf("%s: unexpected filter length %d", goarch, len(insns))
		}
		denyIdx := len(insns) - 1
		allowIdx := len(insns) - 2
		if insns[0] != (unix.SockFilter{Code: bpfLDWABS, K: 4}) {
			t.Fatalf("%s: bad arch load %+v", goarch, insns[0])
		}
		if insns[1].Code != bpfJMPJEQ || insns[1].K != spec.auditArch || int(insns[1].Jf)+2 != denyIdx {
			t.Fatalf("%s: bad arch guard %+v", goarch, insns[1])
		}
		for i, nr := range spec.blocked {
			insn := insns[3+i]
			if insn.Code != bpfJMPJEQ || insn.K != nr || 3+i+1+int(insn.Jt) != denyIdx || insn.Jf != 0 {
				t.Fatalf("%s: bad syscall jump[%d] %+v", goarch, i, insn)
			}
		}
		if insns[allowIdx].K != seccompRetAllow || insns[denyIdx].K&0xffff0000 != seccompRetErrno {
			t.Fatalf("%s: bad return instructions", goarch)
		}
	}
}

func TestParseEnvOptionsAndBuildLaunchArgs(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "proxy.env")
	if err := os.WriteFile(envFile, []byte("# comment\nEDGE_PROXY_ARGS=\"--allow-target 127.0.0.1:8080 --public-egress\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := parseEnvOptions(envFile, "EDGE_PROXY_ARGS", false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--allow-target", "127.0.0.1:8080", "--public-egress"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if err := os.Chmod(envFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := parseEnvOptions(envFile, "EDGE_PROXY_ARGS", false); err == nil {
		t.Fatal("accepted world-readable env file")
	}
	_ = os.Chmod(envFile, 0o600)
	argv, err := buildLaunchArgs("proxy", "/opt/edge-node/current", "/var/lib/edge-node", "/run/edge-bird", dir)
	if err != nil {
		t.Fatal(err)
	}
	wantArgv := []string{"/opt/edge-node/current/edge-proxy", "--state", "/var/lib/edge-node/proxy", "--allow-target", "127.0.0.1:8080", "--public-egress"}
	if !reflect.DeepEqual(argv, wantArgv) {
		t.Fatalf("argv=%v, want %v", argv, wantArgv)
	}
}
