// Package output provides filesystem helpers used by the recon orchestrators
// to write their human-readable result files.
package output

import (
	"os"
	"path/filepath"
	"time"
)

// EnsureDir creates the directory (and parents) if it does not exist.
func EnsureDir(path string) error {
	return os.MkdirAll(path, 0750)
}

// WriteText writes text content to path, creating/truncating the file.
func WriteText(path, content string) error {
	if err := EnsureDir(filepath.Dir(path)); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0600)
}

// WriteBinary writes raw bytes to path.
func WriteBinary(path string, data []byte) error {
	if err := EnsureDir(filepath.Dir(path)); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// Now returns the current UTC time as a formatted string.
func Now() string {
	return time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
}
