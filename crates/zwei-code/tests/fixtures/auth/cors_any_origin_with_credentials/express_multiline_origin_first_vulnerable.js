app.use(
  cors({
    origin: true,
    methods: ['GET', 'POST'],
    credentials: true,
  })
);
