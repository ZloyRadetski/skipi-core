// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build !android && !with_purego

package naive

import (
	"strings"
	"testing"
)

// Without cronet in the build, a naive outbound still parses and loads; only a stream fails, with a clear reason.
func TestStubBuildFailsStreamsWithAClearError(t *testing.T) {
	p := newPool()
	swapPool(t, p)
	h := testHandler(t, testConfig("naive.example.com"), p)
	err := h.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, nil)
	if err == nil || !strings.Contains(err.Error(), "naive: not available in this build") {
		t.Fatalf("err = %v", err)
	}
}

func TestStubFactoryError(t *testing.T) {
	_, err := factory(engineSpec{Config: testConfig("naive.example.com")})
	if err == nil || err.Error() != "naive: not available in this build" {
		t.Fatalf("err = %v", err)
	}
}
