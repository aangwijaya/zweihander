import session from 'express-session';

app.use(session({ secret: config.sessionSecret, resave: false }));
