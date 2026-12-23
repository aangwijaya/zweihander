"use client";

const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;

export default function Page() {
  return <main>{anonKey}{supabaseUrl}</main>;
}
