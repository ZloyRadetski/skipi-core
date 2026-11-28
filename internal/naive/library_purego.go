// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build with_purego && !android

package naive

import (
	"os"
	"runtime"
	"sync"

	cronet "github.com/sagernet/cronet-go"
)

var (
	libraryMu     sync.Mutex
	libraryLoaded bool
)

// loadLibrary loads libcronet once, by absolute path: cronet-go takes the first path it is given and searches
// the executable's folder and PATH when it is given none, which for a DLL loaded into an arbitrary host
// process means the host's folder. A missing file is an ordinary error (and tried again next time, so that
// installing the library fixes the next stream without a restart); a file that does not load is final.
func loadLibrary() error {
	libraryMu.Lock()
	defer libraryMu.Unlock()
	if libraryLoaded {
		return nil
	}
	path, err := locateLibrary(runtime.GOOS, os.Getenv, moduleDir, fileExists)
	if err != nil {
		return err
	}
	if err := cronet.LoadLibrary(path); err != nil {
		return err
	}
	libraryLoaded = true
	return nil
}
