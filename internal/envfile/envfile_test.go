package envfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOptional(t *testing.T) {
	dir := t.TempDir()
	if err := LoadOptional(filepath.Join(dir, "missing.env")); err != nil {
		t.Fatalf("missing file should be ignored, got %v", err)
	}

	envPath := filepath.Join(dir, ".env")
	content := `
# comment line
WG_TEST_PLAIN=hello # inline comment
WG_TEST_QUOTED="value with spaces"
WG_TEST_SINGLE='raw # not a comment'
export WG_TEST_EXPORT=exported
WG_TEST_PRESET=from_file
`
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("WG_TEST_PRESET", "from_env")
	t.Cleanup(func() {
		for _, k := range []string{"WG_TEST_PLAIN", "WG_TEST_QUOTED", "WG_TEST_SINGLE", "WG_TEST_EXPORT"} {
			_ = os.Unsetenv(k)
		}
	})

	if err := LoadOptional(envPath); err != nil {
		t.Fatalf("LoadOptional failed: %v", err)
	}
	want := map[string]string{
		"WG_TEST_PLAIN":  "hello",
		"WG_TEST_QUOTED": "value with spaces",
		"WG_TEST_SINGLE": "raw # not a comment",
		"WG_TEST_EXPORT": "exported",
		"WG_TEST_PRESET": "from_env",
	}
	for k, w := range want {
		if got := os.Getenv(k); got != w {
			t.Errorf("%s: got %q, want %q", k, got, w)
		}
	}
}

func TestValidators(t *testing.T) {
	if p, err := ValidatePort("PORT", "51820"); err != nil || p != "51820" {
		t.Fatalf("valid port failed: %q %v", p, err)
	}
	for _, bad := range []string{"", "0", "70000", "abc", "-1"} {
		if _, err := ValidatePort("PORT", bad); err == nil {
			t.Errorf("expected error for port %q", bad)
		}
	}

	if ep, err := NormalizeEndpoint("/hooks/beacon"); err != nil || ep != "hooks/beacon" {
		t.Fatalf("NormalizeEndpoint failed: %q %v", ep, err)
	}
	for _, bad := range []string{"", "/", "a..b", "foo?bar=1", "foo bar", "foo#bar"} {
		if _, err := NormalizeEndpoint(bad); err == nil {
			t.Errorf("expected error for endpoint %q", bad)
		}
	}
}
