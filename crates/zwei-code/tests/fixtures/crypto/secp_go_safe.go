package main

import "crypto/ed25519"

func main() {
	pub, priv, _ := ed25519.GenerateKey(nil)
	sig := ed25519.Sign(priv, []byte("payload"))
	_ = sig
	_ = pub
}
