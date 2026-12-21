//go:build linux

package config

import (
	"fmt"
	"os"
	"syscall"
)

// FileIdentity returns a metadata fingerprint including size, mtime, dev, inode, and ctime
// so same-size same-mtime atomic renames on coarse Linux clocks never cause stale cache hits.
func FileIdentity(fi os.FileInfo) string {
	if fi == nil {
		return ""
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return fmt.Sprintf("%d|%d|%d|%d|%d", fi.Size(), fi.ModTime().UnixNano(), st.Dev, st.Ino, st.Ctim.Nano())
	}
	return fmt.Sprintf("%d|%d", fi.Size(), fi.ModTime().UnixNano())
}
