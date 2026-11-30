package main

import "testing"

// The window search runs without errors and finds nothing for an unknown title.
func TestRaiseWindowNoMatch(t *testing.T) {
	if raiseWindow("zz-no-such-window-title-zz") {
		t.Fatal("must not find a window")
	}
}
