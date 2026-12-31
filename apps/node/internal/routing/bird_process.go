package routing

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type CommandRunner func(context.Context, string, ...string) ([]byte, error)

type BIRDSpeaker struct {
	HostOnly   bool
	Binary     string
	Client     string
	ConfigPath string
	SitePath   string
	Socket     string
	Run        CommandRunner
}

func (s BIRDSpeaker) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.Run != nil {
		return s.Run(ctx, name, args...)
	}
	output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return output, fmt.Errorf("%s failed", filepath.Base(name))
	}
	return output, nil
}

func (s BIRDSpeaker) render(cfg Config) ([]byte, error) {
	var site []byte
	if s.SitePath != "" && cfg.BGPEnabled {
		// Only a host administrator can supply native BIRD declarations.
		// Open with O_NOFOLLOW and verify root ownership on the fd.
		if !filepath.IsAbs(s.SitePath) {
			return nil, fmt.Errorf("invalid BIRD site policy")
		}
		fd, openErr := unix.Open(s.SitePath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			return nil, fmt.Errorf("invalid BIRD site policy")
		}
		f := os.NewFile(uintptr(fd), s.SitePath)
		var st unix.Stat_t
		if fstatErr := unix.Fstat(fd, &st); fstatErr != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Size <= 0 || st.Size > 1<<20 {
			_ = f.Close()
			return nil, fmt.Errorf("invalid BIRD site policy")
		}
		var readErr error
		site, readErr = io.ReadAll(io.LimitReader(f, (1<<20)+1))
		_ = f.Close()
		if readErr != nil || len(site) > 1<<20 {
			return nil, fmt.Errorf("cannot read BIRD site policy")
		}
	}
	return render(cfg, site)
}

func (s BIRDSpeaker) Prepare(ctx context.Context, cfg Config) ([]byte, error) {
	rendered, err := s.render(cfg)
	if err != nil {
		return nil, err
	}
	if s.ConfigPath == "" {
		return nil, fmt.Errorf("missing BIRD configuration path")
	}
	candidate := s.ConfigPath + ".candidate"
	if err = writePrivate(candidate, rendered); err != nil {
		return nil, err
	}
	defer os.Remove(candidate)
	if _, err = s.command(ctx, s.Binary, "-p", "-c", candidate); err != nil {
		return nil, fmt.Errorf("BIRD rejected candidate configuration")
	}
	return rendered, nil
}

func (s BIRDSpeaker) Activate(ctx context.Context, candidate []byte) error {
	if !filepath.IsAbs(s.ConfigPath) || !isPrintableASCII(s.ConfigPath) || strings.ContainsAny(s.ConfigPath, "\\\"\x00\r\n") || s.Socket == "" || len(candidate) == 0 {
		return fmt.Errorf("invalid BIRD activation request")
	}
	previous, previousErr := os.ReadFile(s.ConfigPath)
	if previousErr != nil && !os.IsNotExist(previousErr) {
		return previousErr
	}
	if err := writePrivate(s.ConfigPath, candidate); err != nil {
		return err
	}
	// The daemon can have a different default file. Require a completed
	// reload of this exact managed file before returning a verified result.
	if err := s.confirmConfiguration(ctx); err != nil {
		if previousErr == nil {
			err = writePrivate(s.ConfigPath, previous)
		} else {
			err = os.Remove(s.ConfigPath)
		}
		if err != nil {
			return fmt.Errorf("BIRD reload and file restoration failed: %w", err)
		}
		return fmt.Errorf("BIRD did not confirm the managed configuration")
	}
	return nil
}

// A protocol restart can complete asynchronously. Do not acknowledge a
// queued reload. Wait for the daemon to settle and require an explicit
// acknowledgement of the exact same configuration file.
func (s BIRDSpeaker) confirmConfiguration(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for {
		output, err := s.command(ctx, s.Client, "-s", s.Socket, fmt.Sprintf("configure %q", s.ConfigPath))
		if err != nil {
			return err
		}
		reply := strings.TrimSpace(string(output))
		switch reply[strings.LastIndexByte(reply, '\n')+1:] {
		case "Reconfigured":
			return nil
		case "Reconfiguration in progress", "Reconfiguration already in progress, queueing new config":
		default:
			return fmt.Errorf("unexpected BIRD configure response")
		}
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
			if err := s.Status(ctx); err == nil {
				break
			}
		}
	}
}

func (s BIRDSpeaker) Status(ctx context.Context) error {
	output, err := s.command(ctx, s.Client, "-s", s.Socket, "show status")
	if err != nil {
		return err
	}
	text := string(output)
	if !strings.Contains(text, "Daemon is up and running") || strings.Contains(text, "Reconfiguration in progress") {
		return fmt.Errorf("unexpected BIRD status")
	}
	return nil
}

func writePrivate(path string, content []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	tmp := file.Name()
	if _, err = file.Write(content); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
