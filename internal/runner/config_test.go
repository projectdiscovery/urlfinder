package runner

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestProviderConfigListsSourcesThatAcceptKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provider-config.yaml")
	if err := createProviderConfigYAML(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string][]string{}
	if err := yaml.Unmarshal(data, keys); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"alienvault", "urlscan", "virustotal"} {
		if _, ok := keys[name]; !ok {
			t.Errorf("provider config is missing %q: %s", name, data)
		}
	}
	if _, ok := keys["waybackarchive"]; ok {
		t.Errorf("provider config lists keyless source waybackarchive: %s", data)
	}
}

func TestCreateProviderConfigCreatesMissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "urlfinder", "provider-config.yaml")
	if err := createProviderConfigYAML(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	// Windows does not report unix permission bits
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("config directory is accessible to other users: %o", perm)
		}
	}
}
