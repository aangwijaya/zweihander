app.use(
  cors({
    credentials: true,
    methods: ['GET', 'POST'],
    origin: true,
  })
);
