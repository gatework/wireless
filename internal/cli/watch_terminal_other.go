//go:build !darwin && !linux

package cli

import "io"

func quietWatchInput(io.Reader) (func() error, error) { return func() error { return nil }, nil }
