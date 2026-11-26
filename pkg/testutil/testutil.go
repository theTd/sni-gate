// Package testutil holds helpers shared by package tests.
package testutil

import (
	"os"
	"testing"
	"time"
)

// TempDir creates a temporary directory with retrying cleanup. Windows
// filesystems (notably with antivirus scanning) can briefly report a just
// emptied directory as non-empty, which makes testing.TempDir's strict cleanup
// flaky.
func TempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sni-gate-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for range 20 {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	})
	return dir
}
