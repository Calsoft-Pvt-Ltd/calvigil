package config

import (
	"os"
	"testing"

	"github.com/Calsoft-Pvt-Ltd/calvigil/tests/testenv"
	"github.com/zalando/go-keyring"
)

// TestMain pins the secret store to the file backend by default so the test
// suite is hermetic and never prompts an OS keychain. Tests that specifically
// exercise the keyring backend opt into keyring.MockInit() themselves.
func TestMain(m *testing.M) {
	// MockInit is idempotent; calling it here guarantees keyring-specific
	// tests never touch the real OS credential manager either.
	keyring.MockInit()
	os.Exit(testenv.Run(m))
}
