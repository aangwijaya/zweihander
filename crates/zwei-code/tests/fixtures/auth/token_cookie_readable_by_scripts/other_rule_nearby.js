res.cookie('token', 'FAKEtokenEXAMPLE123', { httpOnly: true });
jwt.verify(t, key, { ignoreExpiration: true });
