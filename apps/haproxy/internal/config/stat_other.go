//go:build !linux

package config

import (
	"fmt"
	"os"
)

// FileIdentity returns a metadata fingerprint for non-Linux platforms.
func FileIdentity(fi os.FileInfo) string {
	if fi == nil {
		return ""
	}
	return fmt.Sprintf("%d|%d", fi.Size(), fi.ModTime().UnixNano())
}
