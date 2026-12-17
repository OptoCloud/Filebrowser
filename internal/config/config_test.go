package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDeploymentPolicy(t *testing.T) {
	base := Default()
	base.DatabaseURL = "postgres://localhost/test"
	base.AppOrigin = "https://files.example.org"
	base.ShareOrigin = "https://share.example.org"
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		if err := base.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for name, change := range map[string]func(*Config){
		"same origin":       func(c *Config) { c.ShareOrigin = c.AppOrigin },
		"plaintext":         func(c *Config) { c.AppOrigin = "http://files.example.org" },
		"missing isolation": func(c *Config) { c.Media.Sandbox = "none" },
		"unknown sandbox":   func(c *Config) { c.Media.Sandbox = "unknown" },
		"invalid proxy":     func(c *Config) { c.TrustedProxies = []string{"invalid"} },
		"incomplete bucket": func(c *Config) { c.R2.Endpoint = "https://bucket.example.org" },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			change(&c)
			if c.Validate() == nil {
				t.Fatal("accepted invalid deployment")
			}
		})
	}
	base.Dev = true
	base.Media.Sandbox = "none"
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownSetting(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.toml")
	if err := os.WriteFile(p, []byte("dev=true\ndatabase_url='test'\nunknown=true"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("accepted unknown setting")
	}
}
