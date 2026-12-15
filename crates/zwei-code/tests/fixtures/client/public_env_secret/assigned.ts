export const NEXT_PUBLIC_SECRET_KEY = "FAKEassignedSecretValue";
export const config = { VITE_PRIVATE_TOKEN: 'FAKEyamlStyleToken' };
if (process.env.NEXT_PUBLIC_SECRET_KEY === undefined) throw new Error("missing");
