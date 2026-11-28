// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build with_purego && !android

package naive

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A desktop build without libcronet next to it reports where it looked, instead of crashing or hanging.
func TestMissingLibraryIsACleanError(t *testing.T) {
	libraryMu.Lock()
	loaded := libraryLoaded
	libraryMu.Unlock()
	if loaded {
		t.Skip("libcronet is already loaded in this process")
	}
	missing := filepath.Join(t.TempDir(), "no-such-libcronet")
	t.Setenv(envLibrary, missing)
	_, err := platformFactory(engineSpec{Config: testConfig("naive.example.com")})
	if err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("err = %v, want the missing path named", err)
	}
	libraryMu.Lock()
	defer libraryMu.Unlock()
	if libraryLoaded {
		t.Fatal("a missing library counts as loaded")
	}
}

func TestDefaultLookupNamesTheFolderOfTheRunningCode(t *testing.T) {
	libraryMu.Lock()
	loaded := libraryLoaded
	libraryMu.Unlock()
	if loaded {
		t.Skip("libcronet is already loaded in this process")
	}
	t.Setenv(envLibrary, "")
	dir, err := moduleDir()
	if err != nil {
		t.Fatal(err)
	}
	_, err = platformFactory(engineSpec{Config: testConfig("naive.example.com")})
	if err == nil || !strings.Contains(filepath.ToSlash(err.Error()), filepath.ToSlash(dir)) || !strings.Contains(err.Error(), libraryFileName(runtime.GOOS)) {
		t.Fatalf("err = %v, want the expected path in %s", err, dir)
	}
}
