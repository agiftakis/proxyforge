//go:build !windows

package main

import "os"

// createPrivateFile creates a new file that only the current user can access.
func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}
