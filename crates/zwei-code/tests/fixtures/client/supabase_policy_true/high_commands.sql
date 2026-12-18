create policy "update all rows" on public.notes for update to authenticated using (true);
create policy "delete all rows" on public.notes for delete to authenticated using (true);
create policy "all rows" on public.notes for all to authenticated using (true);
create policy "default all" on public.notes to authenticated using (true);
create policy "select anon" on public.notes for select to anon using (true);
create policy "select public" on public.notes for select to public using (true);
create policy "insert with check" on public.notes for insert to authenticated with check (true);
create policy "select with check" on public.notes for select to authenticated using (true) with check (true);
