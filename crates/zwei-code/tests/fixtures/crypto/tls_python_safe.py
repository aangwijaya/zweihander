import ssl

# The hybrid group is listed, so the list is safe.
context = ssl.create_default_context()
context.set_ecdh_curve('X25519MLKEM768:X25519')
