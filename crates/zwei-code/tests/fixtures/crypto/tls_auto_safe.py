import ssl

# `auto` follows the OpenSSL default list, so it is safe.
context = ssl.create_default_context()
context.set_ecdh_curve('auto')
