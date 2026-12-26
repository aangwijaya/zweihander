import secrets

verification_code = "".join(secrets.choice("0123456789") for _ in range(6))
