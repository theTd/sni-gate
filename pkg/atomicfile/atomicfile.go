// Package atomicfile writes a file via a same-directory temp file, fsync and
// rename so readers never observe a partial document.
package atomicfile

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// rename replaces dst with src. Windows real-time scanners briefly hold a
// handle on just-created files, so the rename can fail with access denied even
// though the temp file is closed; retry for a bounded window and report the
// last error. POSIX renames are attempted once.
func rename(src, dst string) error {
	err := os.Rename(src, dst)
	for i := 0; err != nil && runtime.GOOS == "windows" && i < 40; i++ {
		time.Sleep(25 * time.Millisecond)
		err = os.Rename(src, dst)
	}
	return err
}

// Write atomically replaces path with data, using the usual 0600 mode.
func Write(path string, data []byte) error {
	return WriteFile(path, data, 0o600)
}

// WriteFile atomically replaces path with data and applies perm to the result.
func WriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := rename(tmpName, path); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}
