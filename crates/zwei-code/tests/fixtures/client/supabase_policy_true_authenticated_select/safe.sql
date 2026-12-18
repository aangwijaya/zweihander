create policy "own rows" on public.notes for select to authenticated using (auth.uid() = user_id);
create policy "shared rows" on public.notes for select to authenticated using (is_shared = true);
