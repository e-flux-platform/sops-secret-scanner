package file

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHasEncryptableContent(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{
			name: "matching key at top level",
			body: "credentials:\n  token: x\n",
			want: true,
		},
		{
			name: "matching key in nested map",
			body: "a:\n  credentials:\n    token: x\n",
			want: true,
		},
		{
			name: "matching key in list item",
			body: "integrations:\n  - id: 1\n    credentials:\n      token: x\n",
			want: true,
		},
		{
			name: "matching key in nested list",
			body: "groups:\n  - - id: 1\n      credentials:\n        token: x\n",
			want: true,
		},
		{
			name: "no matching key",
			body: "integrations:\n  - id: 1\n    settings:\n      token: x\n",
			want: false,
		},
		{
			name: "list of scalars only",
			body: "items:\n  - credentials\n  - data\n",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			sopsConfig := "creation_rules:\n" +
				"  - encrypted_regex: ^(data|stringData|credentials)$\n" +
				"    age: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n"
			if err := os.WriteFile(filepath.Join(dir, ".sops.yaml"), []byte(sopsConfig), 0o644); err != nil {
				t.Fatal(err)
			}

			path := filepath.Join(dir, "secret.yaml")
			if err := os.WriteFile(path, []byte(tt.body), 0o644); err != nil {
				t.Fatal(err)
			}

			f, err := Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			if got := f.HasEncryptableContent(); got != tt.want {
				t.Errorf("HasEncryptableContent() = %v, want %v", got, tt.want)
			}
		})
	}
}
