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
	// loadFailure remembers a file that was found but did not load, so that every following stream does not
	// dlopen it again (and log the same error); replacing the file (another size or time) is tried afresh.
	loadFailure struct {
		key libraryFileKey
		err error
	}
	// loadCronet is cronet.LoadLibrary; tests replace it.
	loadCronet = cronet.LoadLibrary
)

type libraryFileKey struct {
	path    string
	size    int64
	modTime int64
}

func libraryKey(path string) libraryFileKey {
	key := libraryFileKey{path: path}
	if info, err := os.Stat(path); err == nil {
		key.size, key.modTime = info.Size(), info.ModTime().UnixNano()
	}
	return key
}

// loadLibrary loads libcronet once, by absolute path: cronet-go takes the first path it is given and searches
// the executable's folder and PATH when it is given none, which for a DLL loaded into an arbitrary host
// process means the host's folder. A missing file is an ordinary error (and tried again next time, so that
// installing the library fixes the next stream without a restart); a file that does not load is final until
// it is replaced.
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
	key := libraryKey(path)
	if loadFailure.err != nil && loadFailure.key == key {
		return loadFailure.err
	}
	if err := loadCronet(path); err != nil {
		loadFailure.key, loadFailure.err = key, err
		return err
	}
	loadFailure.err = nil
	libraryLoaded = true
	return nil
}
