//go:build darwin || linux

package cli

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// quietWatchInput keeps the line discipline and signal keys active. Flushing
// unread keystrokes on restore prevents them reaching the next shell prompt.
func quietWatchInput(input io.Reader) (func() error, error) {
	noop := func() error { return nil }
	f, ok := input.(*os.File)
	if !ok {
		return noop, nil
	}
	fd := int(f.Fd())
	if !term.IsTerminal(fd) {
		return noop, nil
	}
	group, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if errors.Is(err, unix.ENOTTY) || (err == nil && group != unix.Getpgrp()) {
		return noop, nil
	}
	if err != nil {
		return nil, err
	}
	saved, err := unix.IoctlGetTermios(fd, watchGetAttr)
	if err != nil {
		return nil, err
	}
	quiet := *saved
	quiet.Lflag &^= unix.ECHO | unix.ECHONL
	if err := unix.IoctlSetTermios(fd, watchSetAttr, &quiet); err != nil {
		return nil, err
	}
	return func() error { return unix.IoctlSetTermios(fd, watchRestoreAttr, saved) }, nil
}
