package main

import "github.com/btcsuite/btcd/btcec/v2"

func main() {
	key, _ := btcec.NewPrivateKey()
	_ = key
}
