// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// envLibrary names the environment variable that points at libcronet and overrides the lookup (tests, or a
// development build run from a folder without the library).
const envLibrary = "SKIPI_CRONET_LIBRARY"

// libraryFileName is the file name of libcronet on the system.
func libraryFileName(goos string) string {
	switch goos {
	case "windows":
		return "libcronet.dll"
	case "darwin", "ios":
		return "libcronet.dylib"
	default:
		return "libcronet.so"
	}
}

// locateLibrary finds libcronet on a desktop system: SKIPI_CRONET_LIBRARY if set (and then it has to exist),
// otherwise next to the SKIPI Core shared library, and on macOS also in the Frameworks folder of the application
// bundle (../Frameworks from the folder of the library). It never consults PATH or the working directory: what
// gets loaded is decided by where the Core was installed, not by where it is run from.
//
// getenv, moduleDir and exists are the environment, the folder of the Core library and a file check, passed in
// so that the lookup can be tested.
func locateLibrary(goos string, getenv func(string) string, moduleDir func() (string, error), exists func(string) bool) (string, error) {
	name := libraryFileName(goos)
	if override := getenv(envLibrary); override != "" {
		path, err := filepath.Abs(override)
		if err != nil {
			return "", fmt.Errorf("naive: %s=%q: %w", envLibrary, override, err)
		}
		if !exists(path) {
			return "", fmt.Errorf("naive: %s points at %s, which does not exist", envLibrary, path)
		}
		return path, nil
	}
	dir, err := moduleDir()
	if err != nil {
		return "", fmt.Errorf("naive: cannot tell where the Core library is, so cannot find %s (set %s to its path): %w", name, envLibrary, err)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("naive: %w", err)
	}
	candidates := []string{filepath.Join(dir, name)}
	if goos == "darwin" {
		candidates = append(candidates, filepath.Join(filepath.Dir(dir), "Frameworks", name))
	}
	for _, path := range candidates {
		if exists(path) {
			return path, nil
		}
	}
	return "", fmt.Errorf("naive: %s not found, expected at %s (set %s to use another file)", name, candidates[0], envLibrary)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

var errNoModulePath = errors.New("the path of the shared library is not available on this system")
