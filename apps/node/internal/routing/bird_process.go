package routing

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type CommandRunner func(context.Context, string, ...string) ([]byte, error)

type BIRDSpeaker struct {
	Binary     string
	Client     string
	ConfigPath string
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

func (s BIRDSpeaker) Prepare(ctx context.Context, cfg Config) ([]byte, error) {
	rendered, err := Render(cfg)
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
	if _, err = s.command(ctx, s.Binary, "-p", "-c", candidate); err != nil {
		_ = os.Remove(candidate)
		return nil, fmt.Errorf("BIRD rejected candidate configuration")
	}
	return rendered, nil
}

func (s BIRDSpeaker) Activate(ctx context.Context, candidate []byte) error {
	if s.ConfigPath == "" || s.Socket == "" || len(candidate) == 0 {
		return fmt.Errorf("invalid BIRD activation request")
	}
	previous, previousErr := os.ReadFile(s.ConfigPath)
	if previousErr != nil && !os.IsNotExist(previousErr) {
		return previousErr
	}
	if err := writePrivate(s.ConfigPath, candidate); err != nil {
		return err
	}
	if _, err := s.command(ctx, s.Client, "-s", s.Socket, "configure"); err != nil {
		if len(previous) > 0 {
			_ = writePrivate(s.ConfigPath, previous)
		}
		return fmt.Errorf("BIRD reload failed; previous configuration restored")
	}
	return nil
}

func (s BIRDSpeaker) Status(ctx context.Context) error {
	output, err := s.command(ctx, s.Client, "-s", s.Socket, "show status")
	if err != nil {
		return err
	}
	if !strings.Contains(string(output), "BIRD") {
		return fmt.Errorf("unexpected BIRD status")
	}
	return nil
}

func writePrivate(path string, content []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	digest := sha256.Sum256(content)
	name := fmt.Sprintf(".%s-%x.tmp", filepath.Base(path), digest[:8])
	tmp := filepath.Join(dir, name)
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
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
	return nil
}
