create policy "public read" on public.notes for select to anon using (true);
create policy "anyone write" on public.notes for insert to authenticated with check (true);
