package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

const proxyEnv = "# comment\nEDGE_PROXY_ARGS=\"--allow-target 127.0.0.1:8080 --public-egress\"\n"

func TestParseEnvAssignment(t *testing.T) {
	got, err := parseEnvAssignment([]byte(proxyEnv), "EDGE_PROXY_ARGS")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--allow-target", "127.0.0.1:8080", "--public-egress"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, raw := range []string{"", "OTHER=1", "EDGE_PROXY_ARGS=\"bad", "EDGE_PROXY_ARGS=a\nEDGE_PROXY_ARGS=b", proxyEnv + "PATH=/tmp"} {
		if _, err := parseEnvAssignment([]byte(raw), "EDGE_PROXY_ARGS"); err == nil {
			t.Errorf("accepted invalid assignment %q", raw)
		}
	}
}

func TestLaunchWithoutEnvFile(t *testing.T) {
	dir := t.TempDir()
	argv, err := buildLaunchArgs("node", "/opt/edge-node/current", launchStateDir, launchBirdDir, dir)
	want := []string{"/opt/edge-node/current/edge-node", "run", "--state", "/var/lib/edge-node"}
	if err != nil || !reflect.DeepEqual(argv, want) {
		t.Fatalf("node without optional env: got %v, %v, want %v", argv, err, want)
	}
	if _, err := buildLaunchArgs("proxy", "/opt/edge-node/current", launchStateDir, launchBirdDir, dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("proxy without required env: got %v, want missing file", err)
	}
}

func TestParseEnvOptionsAndBuildLaunchArgs(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "proxy.env")
	if err := os.WriteFile(envFile, []byte(proxyEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "proxy.link")
	if err := os.Symlink(envFile, link); err != nil {
		t.Fatal(err)
	}
	if _, err := parseEnvOptions(link, "EDGE_PROXY_ARGS", false); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("opening symlink: got %v, want ELOOP", err)
	}
	if err := os.Chmod(envFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := parseEnvOptions(envFile, "EDGE_PROXY_ARGS", false); err == nil {
		t.Fatal("accepted world-readable env file")
	}
	if err := os.Chmod(envFile, 0o600); err != nil {
		t.Fatal(err)
	}
	argv, err := buildLaunchArgs("proxy", "/opt/edge-node/current", "/var/lib/edge-node", "/run/edge-bird", dir)
	// The fixture belongs to the test runner, which may be unprivileged.
	if os.Geteuid() != 0 {
		if err == nil || !strings.Contains(err.Error(), "protected root-owned file") {
			t.Fatalf("expected rejection of a non-root env file, got %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	wantArgv := []string{"/opt/edge-node/current/edge-proxy", "--state", "/var/lib/edge-node/proxy", "--allow-target", "127.0.0.1:8080", "--public-egress"}
	if !reflect.DeepEqual(argv, wantArgv) {
		t.Fatalf("argv=%v, want %v", argv, wantArgv)
	}
}

func TestAccessLaunchWithoutBIRD(t *testing.T) {
	dir := t.TempDir()
	argv, err := buildLaunchArgs("access", "/opt/edge-node/current", launchStateDir, launchBirdDir, dir)
	if err != nil || !reflect.DeepEqual(argv, []string{"/opt/edge-node/current/edge-router", "--state", "/var/lib/edge-node/router", "--host-only"}) {
		t.Fatalf("access argv=%v, err=%v", argv, err)
	}
	if !reflect.DeepEqual(launchCaps["access"], []string{"net_admin"}) {
		t.Fatal("access capabilities")
	}
	if err = command(t.Context(), []string{"run", "--state", dir, "--access-state", dir, "--routing-state", dir}); err == nil {
		t.Fatal("access and BGP flags must conflict")
	}
}
