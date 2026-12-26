const session = require('express-session');

app.use(session({
  secret: "FAKEsessionSecret1234567890",
  resave: false,
  saveUninitialized: false,
}));
