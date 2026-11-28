// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build linux && !android

package naive

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
)

// moduleDir is the folder of the shared object this code was loaded from. dladdr would need cgo (the desktop
// library has it, a plain test binary may not); /proc/self/maps lists every mapped file with its address range
// and works the same either way. The anchor is the address of one of our own functions.
func moduleDir() (string, error) {
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return "", err
	}
	path, ok := pathOfMappingContaining(string(maps), reflect.ValueOf(moduleDir).Pointer())
	if !ok {
		return "", errNoModulePath
	}
	return filepath.Dir(path), nil
}

// pathOfMappingContaining finds the file mapped over addr in the text of /proc/self/maps. Lines are
// "start-end perms offset dev inode path"; the path may contain spaces and ends with " (deleted)" when the file
// was removed. Anonymous and special ([stack], [vdso]) mappings are not files.
func pathOfMappingContaining(maps string, addr uintptr) (string, bool) {
	for _, line := range strings.Split(maps, "\n") {
		fields := strings.SplitN(line, " ", 6)
		if len(fields) < 6 {
			continue
		}
		start, end, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		lo, err1 := strconv.ParseUint(start, 16, 64)
		hi, err2 := strconv.ParseUint(end, 16, 64)
		if err1 != nil || err2 != nil || uint64(addr) < lo || uint64(addr) >= hi {
			continue
		}
		path := strings.TrimSpace(fields[5])
		path = strings.TrimSuffix(path, " (deleted)")
		if !strings.HasPrefix(path, "/") {
			return "", false
		}
		return path, true
	}
	return "", false
}
