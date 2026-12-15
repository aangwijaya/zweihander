package main

import "crypto/tls"

func main() {
	cfg := &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
	_ = cfg
}
