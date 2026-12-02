//go:build !windows && !linux && !darwin

package install

import "errors"

func defaultPaths() (Paths, error) { return Paths{}, errors.New("not supported on this system") }

func createShortcuts(Paths) error { return errors.New("not supported on this system") }
