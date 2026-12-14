from ecdsa import SigningKey, SECP256k1

key = SigningKey.generate(curve=SECP256k1)
