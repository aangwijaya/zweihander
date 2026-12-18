create policy "read all as user" on public.notes for select to authenticated using (true);
CREATE POLICY "read all as member" ON "public"."notes" FOR SELECT TO authenticated USING (true);
