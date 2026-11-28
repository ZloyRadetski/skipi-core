// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build !android && !with_purego

package naive

import "errors"

// platformFactory is what a build without cronet gets: the outbound is known and its configs load, but no
// stream can be opened. Desktop builds need -tags with_purego, Android builds link cronet.
func platformFactory(engineSpec) (client, error) {
	return nil, errors.New("naive: not available in this build")
}
