import { createClient } from "@supabase/supabase-js";

const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

export async function POST() {
  const supabase = createClient(process.env.SUPABASE_URL, key);
  return Response.json({ ok: true });
}
