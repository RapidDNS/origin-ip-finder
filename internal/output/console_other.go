//go:build !windows

package output

import "os"

func enableANSI(_ *os.File) bool { return true }
