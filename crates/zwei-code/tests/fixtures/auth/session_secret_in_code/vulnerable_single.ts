import session from 'express-session';

export const middleware = session({ secret: 'FAKEsessionSecret1234567890' });
