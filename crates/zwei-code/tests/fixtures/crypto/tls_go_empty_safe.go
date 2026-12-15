package main

import "crypto/tls"

func main() {
	// An empty list is the Go default, which includes X25519MLKEM768, so it is
	// the same as no override.
	cfg := &tls.Config{
		CurvePreferences: []tls.CurveID{},
	}
	_ = cfg
}
