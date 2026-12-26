app.use(session({
  cookie: { httpOnly: false },
  store: MongoStore.create({ mongoUrl, crypto: { secret: storeSecret } }),
}));
