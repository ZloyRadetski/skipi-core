// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestLibraryFileName(t *testing.T) {
	for goos, want := range map[string]string{
		"windows": "libcronet.dll",
		"linux":   "libcronet.so",
		"android": "libcronet.so",
		"darwin":  "libcronet.dylib",
	} {
		if got := libraryFileName(goos); got != want {
			t.Errorf("%s: %q, want %q", goos, got, want)
		}
	}
}

// at is a path of the host system for a slash path of the examples, in the form the file table is keyed by.
func at(path string) string {
	abs, _ := filepath.Abs(filepath.FromSlash(path))
	return filepath.ToSlash(abs)
}

type lookup struct {
	env    map[string]string
	dir    string
	dirErr error
	files  map[string]bool
}

func (l lookup) find(goos string) (string, error) {
	return locateLibrary(goos, func(k string) string { return l.env[k] },
		func() (string, error) { return l.dir, l.dirErr },
		func(p string) bool { return l.files[filepath.ToSlash(p)] })
}

func TestLocateLibraryNextToTheCoreLibrary(t *testing.T) {
	l := lookup{dir: at("/opt/skipi"), files: map[string]bool{at("/opt/skipi/libcronet.so"): true}}
	got, err := l.find("linux")
	if err != nil || filepath.ToSlash(got) != at("/opt/skipi/libcronet.so") {
		t.Fatalf("path = %q, err = %v", got, err)
	}
}

func TestLocateLibraryEnvOverrideWins(t *testing.T) {
	l := lookup{
		env:   map[string]string{"SKIPI_CRONET_LIBRARY": at("/custom/cronet.so")},
		dir:   at("/opt/skipi"),
		files: map[string]bool{at("/custom/cronet.so"): true, at("/opt/skipi/libcronet.so"): true},
	}
	got, err := l.find("linux")
	if err != nil || filepath.ToSlash(got) != at("/custom/cronet.so") {
		t.Fatalf("path = %q, err = %v", got, err)
	}
}

func TestLocateLibraryEnvOverrideMustExist(t *testing.T) {
	l := lookup{
		env:   map[string]string{"SKIPI_CRONET_LIBRARY": at("/custom/missing.so")},
		dir:   at("/opt/skipi"),
		files: map[string]bool{at("/opt/skipi/libcronet.so"): true},
	}
	_, err := l.find("linux")
	if err == nil || !strings.Contains(err.Error(), "SKIPI_CRONET_LIBRARY") || !strings.Contains(err.Error(), "missing.so") {
		t.Fatalf("err = %v: a bad override must be reported, not silently replaced by the default", err)
	}
}

func TestLocateLibraryMissingNamesTheExpectedPath(t *testing.T) {
	l := lookup{dir: at("/opt/skipi")}
	_, err := l.find("linux")
	if err == nil {
		t.Fatal("a missing library was not reported")
	}
	for _, want := range []string{"naive:", "libcronet.so", at("/opt/skipi"), "SKIPI_CRONET_LIBRARY"} {
		if !strings.Contains(filepath.ToSlash(err.Error()), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestLocateLibraryMacOSAlsoChecksFrameworks(t *testing.T) {
	l := lookup{dir: at("/Applications/SKIPI.app/Contents/MacOS"), files: map[string]bool{at("/Applications/SKIPI.app/Contents/Frameworks/libcronet.dylib"): true}}
	got, err := l.find("darwin")
	if err != nil || filepath.ToSlash(got) != at("/Applications/SKIPI.app/Contents/Frameworks/libcronet.dylib") {
		t.Fatalf("path = %q, err = %v", got, err)
	}
	// The library beside the Core library is preferred.
	l.files[at("/Applications/SKIPI.app/Contents/MacOS/libcronet.dylib")] = true
	got, _ = l.find("darwin")
	if filepath.ToSlash(got) != at("/Applications/SKIPI.app/Contents/MacOS/libcronet.dylib") {
		t.Fatalf("path = %q, want the one next to the library", got)
	}
}

func TestLocateLibraryOtherSystemsDoNotLookInFrameworks(t *testing.T) {
	l := lookup{dir: at("/opt/skipi/bin"), files: map[string]bool{at("/opt/skipi/Frameworks/libcronet.so"): true}}
	if _, err := l.find("linux"); err == nil {
		t.Fatal("Frameworks is a macOS bundle folder")
	}
}

func TestLocateLibraryWhenTheCoreLibraryCannotBeLocated(t *testing.T) {
	l := lookup{dirErr: errors.New("no module path")}
	_, err := l.find("linux")
	if err == nil || !strings.Contains(err.Error(), "no module path") || !strings.Contains(err.Error(), "SKIPI_CRONET_LIBRARY") {
		t.Fatalf("err = %v", err)
	}
	// The override still works.
	l.env = map[string]string{"SKIPI_CRONET_LIBRARY": at("/custom/cronet.so")}
	l.files = map[string]bool{at("/custom/cronet.so"): true}
	if got, err := l.find("linux"); err != nil || filepath.ToSlash(got) != at("/custom/cronet.so") {
		t.Fatalf("override with an unlocatable module: %q, %v", got, err)
	}
}

func TestLocateLibraryReturnsAnAbsolutePath(t *testing.T) {
	l := lookup{dir: ".", files: map[string]bool{}}
	l.files[at("libcronet.so")] = true
	got, err := l.find("linux")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(got) {
		t.Fatalf("path %q is relative: the load would depend on the working directory", got)
	}
}
