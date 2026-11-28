// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// dlInfo is Dl_info of <dlfcn.h>.
type dlInfo struct {
	fileName *byte
	baseAddr uintptr
	symName  *byte
	symAddr  uintptr
}

var (
	dladdrOnce sync.Once
	dladdr     func(addr uintptr, info *dlInfo) int32
	dladdrErr  error
)

// moduleDir is the folder of the dylib this code was loaded from, from dladdr of one of our own functions.
// purego binds dladdr from libSystem without cgo.
func moduleDir() (string, error) {
	dladdrOnce.Do(func() {
		lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			dladdrErr = err
			return
		}
		purego.RegisterLibFunc(&dladdr, lib, "dladdr")
	})
	if dladdrErr != nil {
		return "", dladdrErr
	}
	var info dlInfo
	if dladdr(reflect.ValueOf(moduleDir).Pointer(), &info) == 0 || info.fileName == nil {
		return "", errNoModulePath
	}
	n := 0
	for *(*byte)(unsafe.Add(unsafe.Pointer(info.fileName), n)) != 0 {
		n++
	}
	path := unsafe.String(info.fileName, n)
	if path == "" {
		return "", errors.New("dladdr returned no file name")
	}
	return filepath.Dir(path), nil
}
