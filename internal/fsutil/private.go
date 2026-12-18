package fsutil

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// WritePrivateFile publishes a complete file with owner-only permissions.
// A fresh file prevents reuse of a previous report's permissions and avoids
// truncating the previous result if rendering fails.
func WritePrivateFile(path string, write func(io.Writer) error) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to replace non-regular file %q", path)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".calvigil-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	writeErr := write(f)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
