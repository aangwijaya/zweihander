// A wildcard origin without credentials is normal for a public API.
app.use(cors({ origin: true }));
