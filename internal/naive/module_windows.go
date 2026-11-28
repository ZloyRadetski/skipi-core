// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"path/filepath"
	"reflect"

	"golang.org/x/sys/windows"
)

// moduleDir is the folder of the module (the Core DLL, or the executable when the code is not in a DLL) this code
// was loaded from. GetModuleHandleEx with FROM_ADDRESS names the module that contains an address, which is right
// whichever process loaded the DLL and whatever its working directory and PATH are.
func moduleDir() (string, error) {
	anchor := reflect.ValueOf(moduleDir).UnsafePointer()
	var module windows.Handle
	err := windows.GetModuleHandleEx(
		windows.GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(*uint16)(anchor), &module)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 4096)
	n, err := windows.GetModuleFileName(module, &buf[0], uint32(len(buf)))
	if err != nil {
		return "", err
	}
	return filepath.Dir(windows.UTF16ToString(buf[:n])), nil
}
