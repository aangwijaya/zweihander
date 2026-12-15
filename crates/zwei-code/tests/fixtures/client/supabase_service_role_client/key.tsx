"use client";

const adminKey = "sb_secret_FAKEsupabaseSecretKey123";
const options = { service_role: "eyJFAKEheader.eyJFAKEpayload.FAKEsignature" };

export default function Admin() {
  return <pre>{adminKey}</pre>;
}
