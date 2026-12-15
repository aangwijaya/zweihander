package main

import "crypto/tls"

func main() {
	cfg := &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	_ = cfg
}
