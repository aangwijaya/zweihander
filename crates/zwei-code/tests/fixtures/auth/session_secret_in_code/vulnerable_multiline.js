app.use(
  session({
    name: 'sid',
    secret: 'FAKEsessionSecret1234567890',
    resave: false,
  })
);
