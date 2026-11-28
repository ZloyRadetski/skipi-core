// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadSetsFindsEverySetUnderPatches(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "set-a", "_add", "pkg", "a.go"), "package pkg\n")
	write(t, filepath.Join(root, "set-b", "modify", "pkg", "b.go.patch"), "@@ -1 +1 @@\n")
	write(t, filepath.Join(root, "notes", "README.md"), "not a patch set\n")
	write(t, filepath.Join(root, "README.md"), "top level file\n")

	sets, err := loadSets(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(sets) != 2 || sets[0].name != "set-a" || sets[1].name != "set-b" {
		t.Fatalf("sets = %+v, want set-a and set-b", sets)
	}
	if len(sets[0].adds) != 1 || sets[0].adds[0] != filepath.Join("pkg", "a.go") {
		t.Fatalf("set-a adds = %v", sets[0].adds)
	}
	if len(sets[1].mods) != 1 || sets[1].mods[0] != filepath.Join("pkg", "b.go.patch") {
		t.Fatalf("set-b mods = %v", sets[1].mods)
	}
}

func TestLoadSetsRejectsOneFileInTwoSets(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "one", "_add", "pkg", "same.go"), "package pkg\n")
	write(t, filepath.Join(root, "two", "_add", "pkg", "same.go"), "package pkg\n")

	_, err := loadSets(root)
	if err == nil || !strings.Contains(err.Error(), "one") || !strings.Contains(err.Error(), "two") {
		t.Fatalf("err = %v, want a conflict naming both sets", err)
	}
}

func TestLoadSetsWithoutSetsFails(t *testing.T) {
	if _, err := loadSets(t.TempDir()); err == nil {
		t.Fatal("an empty patches directory must be an error")
	}
}

func TestStampFollowsGoModAndEverySet(t *testing.T) {
	root := t.TempDir()
	module := t.TempDir()
	write(t, filepath.Join(root, "set-a", "_add", "a.go"), "package a\n")
	sets, err := loadSets(root)
	if err != nil {
		t.Fatal(err)
	}
	base, err := stampOf("v1", module, sets, []byte("module x\n"), []byte("sum\n"))
	if err != nil {
		t.Fatal(err)
	}
	again, _ := stampOf("v1", module, sets, []byte("module x\n"), []byte("sum\n"))
	if again != base {
		t.Fatal("the stamp must be stable for the same inputs")
	}
	if got, _ := stampOf("v1", module, sets, []byte("module x\nrequire y v1\n"), []byte("sum\n")); got == base {
		t.Fatal("the stamp ignores go.mod: the overlay's go.mod would go stale")
	}
	if got, _ := stampOf("v1", module, sets, []byte("module x\n"), []byte("sum2\n")); got == base {
		t.Fatal("the stamp ignores go.sum")
	}
	write(t, filepath.Join(root, "set-a", "_add", "a.go"), "package a // changed\n")
	if got, _ := stampOf("v1", module, sets, []byte("module x\n"), []byte("sum\n")); got == base {
		t.Fatal("the stamp ignores an edited patch file")
	}
}

// A fresh machine (a CI runner whose module cache missed) has not downloaded xray-core yet: go list then names
// no directory, and the overlay downloads the module instead of failing, which builds would mask as unpatched.
func TestModuleInfoDownloadsAModuleThatIsNotInTheCacheYet(t *testing.T) {
	var calls []string
	downloaded := false
	goCmd := func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "list":
			if downloaded {
				return []byte("v1.2.3\n/cache/xray-core@v1.2.3\n"), nil
			}
			return []byte("v1.2.3\n\n"), nil
		case "mod":
			downloaded = true
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected go %v", args)
	}
	version, dir, err := moduleInfo(goCmd)
	if err != nil {
		t.Fatal(err)
	}
	if version != "v1.2.3" || dir != "/cache/xray-core@v1.2.3" {
		t.Fatalf("got %q %q", version, dir)
	}
	if len(calls) != 3 || calls[1] != "mod download "+xrayModule {
		t.Fatalf("go was run as %q", calls)
	}
}

func TestModuleInfoUsesTheCachedModuleWithoutDownloading(t *testing.T) {
	var calls int
	goCmd := func(args ...string) ([]byte, error) {
		calls++
		return []byte("v1.2.3\n/cache/xray-core@v1.2.3\n"), nil
	}
	if _, _, err := moduleInfo(goCmd); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("go ran %d times, want 1", calls)
	}
}
