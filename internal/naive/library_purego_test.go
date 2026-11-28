// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build with_purego && !android

package naive

import (
	"errors"
	"os"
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

// A libcronet that is found but does not load is tried once, not again for every stream; a replaced file is
// tried afresh.
func TestLibraryThatDoesNotLoadIsNotRetried(t *testing.T) {
	libraryMu.Lock()
	loaded := libraryLoaded
	libraryMu.Unlock()
	if loaded {
		t.Skip("libcronet is already loaded in this process")
	}
	path := filepath.Join(t.TempDir(), libraryFileName(runtime.GOOS))
	if err := os.WriteFile(path, []byte("not a library"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envLibrary, path)
	calls := 0
	prev := loadCronet
	loadCronet = func(string) error { calls++; return errors.New("bad image") }
	t.Cleanup(func() {
		libraryMu.Lock()
		loadCronet, loadFailure.err = prev, nil
		libraryMu.Unlock()
	})

	for i := 0; i < 3; i++ {
		if err := loadLibrary(); err == nil || !strings.Contains(err.Error(), "bad image") {
			t.Fatalf("err = %v, want the load error", err)
		}
	}
	if calls != 1 {
		t.Fatalf("loaded %d times, want 1", calls)
	}

	if err := os.WriteFile(path, []byte("a replaced library file"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = loadLibrary()
	if calls != 2 {
		t.Fatalf("loaded %d times after the file was replaced, want 2", calls)
	}
}
