"use client";

const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

export default function Page() {
  return <main>{serviceRoleKey}</main>;
}
