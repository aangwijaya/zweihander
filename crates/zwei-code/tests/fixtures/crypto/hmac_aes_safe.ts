import { createHmac, createCipheriv } from 'node:crypto';

// HMAC-SHA256 and AES-256-GCM are symmetric and never reported.
const mac = createHmac('sha256', key).update('payload').digest('hex');
const cipher = createCipheriv('aes-256-gcm', key, iv);
