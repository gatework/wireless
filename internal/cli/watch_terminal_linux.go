package cli

import "golang.org/x/sys/unix"

const (
	watchGetAttr     = unix.TCGETS
	watchSetAttr     = unix.TCSETS
	watchRestoreAttr = unix.TCSETSF
)
