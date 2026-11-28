//go:build with_purego

package main

import (
	cronet "github.com/sagernet/cronet-go"
	M "github.com/sagernet/sing/common/metadata"
)

// SPIKE: reference cronet-go so it links into the c-shared library.
func naiveSpikeRef() error {
	c, err := cronet.NewNaiveClient(cronet.NaiveClientOptions{ServerAddress: M.ParseSocksaddr("127.0.0.1:1")})
	if err != nil {
		return err
	}
	return c.Close()
}

var _ = naiveSpikeRef
