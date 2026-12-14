import ssl

# Explicit group list without X25519MLKEM768.
context = ssl.create_default_context()
context.set_ecdh_curve('prime256v1')
