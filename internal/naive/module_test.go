// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build windows || (linux && !android) || darwin

package naive

import (
	"os"
	"path/filepath"
	"testing"
)

// Inside a test binary the "shared library" the code lives in is the test executable itself.
func TestModuleDirIsWhereTheRunningCodeLives(t *testing.T) {
	got, err := moduleDir()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(filepath.Dir(exe))
	if err != nil {
		t.Fatal(err)
	}
	if got, err = filepath.EvalSymlinks(got); err != nil {
		t.Fatal(err)
	}
	if !sameDir(got, want) {
		t.Fatalf("module dir = %q, want %q", got, want)
	}
}

func sameDir(a, b string) bool {
	ai, err1 := os.Stat(a)
	bi, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(ai, bi)
}
