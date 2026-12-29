package config

import (
	"os"
	"path/filepath"
	"testing"
)

// A config that says nothing about the limits on media tools still has them.
func TestMediaLimitsByDefault(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.toml")
	if err := os.WriteFile(p, []byte("dev = true\ndatabase_url = 'test'\n[media]\nffmpeg = '/usr/bin/ffmpeg'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Media.MemoryLimitMB <= 0 || c.Media.CPUSeconds <= 0 {
		t.Fatalf("no limits by default: memory %d MB, cpu %d s", c.Media.MemoryLimitMB, c.Media.CPUSeconds)
	}
	if !c.Media.Seccomp {
		t.Fatal("the system call filter is not required by default")
	}

	// Turning one off is the operator's explicit choice.
	if err := os.WriteFile(p, []byte("dev = true\ndatabase_url = 'test'\n[media]\nmemory_limit_mb = 0\nseccomp = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(p); err != nil || c.Media.MemoryLimitMB != 0 || c.Media.Seccomp {
		t.Fatalf("explicit settings not kept: %+v, %v", c.Media, err)
	}

	for _, change := range []func(*Config){
		func(c *Config) { c.Media.MemoryLimitMB = -1 },
		func(c *Config) { c.Media.CPUSeconds = -1 },
	} {
		c := Default()
		c.Dev, c.DatabaseURL, c.Media.Sandbox = true, "postgres://localhost/test", "none"
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		change(&c)
		if c.Validate() == nil {
			t.Fatal("accepted a negative limit")
		}
	}
}
