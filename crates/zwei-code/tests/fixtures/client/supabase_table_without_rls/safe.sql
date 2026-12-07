create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  body text
);

alter table public.notes enable row level security;
