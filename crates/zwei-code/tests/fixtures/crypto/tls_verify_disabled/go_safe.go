package main

import "crypto/tls"

func main() {
	cfg := &tls.Config{InsecureSkipVerify: false}
	_ = cfg
}
