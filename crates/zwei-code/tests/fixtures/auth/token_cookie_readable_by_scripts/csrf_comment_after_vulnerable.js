res.cookie('token', t, {
  httpOnly: false,
  sameSite: 'strict', // CSRF protection
});
