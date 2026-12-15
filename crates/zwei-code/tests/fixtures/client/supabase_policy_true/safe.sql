create policy "own rows" on public.notes for select to authenticated using (auth.uid() = user_id);
create policy "own insert" on public.notes for insert to authenticated with check (auth.uid() = user_id);
