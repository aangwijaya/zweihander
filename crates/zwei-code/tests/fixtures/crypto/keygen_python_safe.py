from cryptography.hazmat.primitives.asymmetric import ed25519

key = ed25519.Ed25519PrivateKey.from_private_bytes(b"EXAMPLEEXAMPLEEXAMPLEEXAMPLE1234")
signature = key.sign(b"payload")
