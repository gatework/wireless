package cli

import "golang.org/x/sys/unix"

const (
	watchGetAttr     = unix.TIOCGETA
	watchSetAttr     = unix.TIOCSETA
	watchRestoreAttr = unix.TIOCSETAF
)
