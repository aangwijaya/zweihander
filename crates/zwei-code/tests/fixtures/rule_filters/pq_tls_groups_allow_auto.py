import ssl

# The `auto` value follows the OpenSSL default, so it is safe.
context = ssl.create_default_context()
context.set_ecdh_curve('auto')
