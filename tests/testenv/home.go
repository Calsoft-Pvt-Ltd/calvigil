// Package testenv isolates tests that read or edit scanner configuration.
package testenv

import (
	"os"
	"testing"
)

// Run sets a disposable home and keeps host credentials out of the scanner.
func Run(m *testing.M) int {
	home, err := os.MkdirTemp("", "calvigil-unit-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(home)
	for _, key := range []string{
		"OPENAI_API_KEY", "OPENAI_MODEL", "NVD_API_KEY", "GITHUB_TOKEN",
		"OSSINDEX_USER", "OSSINDEX_TOKEN", "OLLAMA_URL", "OLLAMA_MODEL",
		"LMSTUDIO_URL", "LMSTUDIO_MODEL", "CALVIGIL_ENTERPRISE_URL",
		"CALVIGIL_ENTERPRISE_API_KEY", "CALVIGIL_API_KEY",
	} {
		if err := os.Unsetenv(key); err != nil {
			panic(err)
		}
	}
	for key, value := range map[string]string{
		"HOME": home, "USERPROFILE": home, "CALVIGIL_SECRET_BACKEND": "file",
	} {
		if err := os.Setenv(key, value); err != nil {
			panic(err)
		}
	}
	return m.Run()
}
