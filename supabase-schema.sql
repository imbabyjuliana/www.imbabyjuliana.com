-- Run this in the Supabase SQL editor before enabling the frontend integration.
-- Then replace SUPABASE_URL and SUPABASE_ANON_KEY in index.html.

create extension if not exists "pgcrypto";

create table if not exists public.profiles (
    id uuid primary key references auth.users(id) on delete cascade,
    username text unique not null check (username ~ '^@[A-Za-z0-9_]{3,24}$'),
    avatar_url text,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table if not exists public.media_likes (
    id uuid primary key default gen_random_uuid(),
    media_id text not null,
    user_id uuid not null references auth.users(id) on delete cascade,
    created_at timestamptz not null default now(),
    unique (media_id, user_id)
);

create table if not exists public.media_comments (
    id uuid primary key default gen_random_uuid(),
    media_id text not null,
    user_id uuid not null references auth.users(id) on delete cascade,
    body text not null check (char_length(body) between 1 and 500),
    created_at timestamptz not null default now()
);

create table if not exists public.media_shares (
    id uuid primary key default gen_random_uuid(),
    media_id text not null,
    user_id uuid references auth.users(id) on delete set null,
    created_at timestamptz not null default now()
);

create index if not exists media_likes_media_id_idx on public.media_likes (media_id);
create index if not exists media_comments_media_id_created_idx on public.media_comments (media_id, created_at);
create index if not exists media_shares_media_id_idx on public.media_shares (media_id);

create or replace function public.handle_new_user_profile()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
    requested_username text;
begin
    requested_username := coalesce(new.raw_user_meta_data->>'username', '@user_' || substr(new.id::text, 1, 6));

    if requested_username !~ '^@[A-Za-z0-9_]{3,24}$' then
        requested_username := '@user_' || substr(new.id::text, 1, 6);
    end if;

    insert into public.profiles (id, username)
    values (new.id, requested_username)
    on conflict (id) do nothing;

    return new;
end;
$$;

drop trigger if exists on_auth_user_created_profile on auth.users;
create trigger on_auth_user_created_profile
after insert on auth.users
for each row execute function public.handle_new_user_profile();

alter table public.profiles enable row level security;
alter table public.media_likes enable row level security;
alter table public.media_comments enable row level security;
alter table public.media_shares enable row level security;

create policy "Profiles are visible to everyone"
on public.profiles for select
to anon, authenticated
using (true);

create policy "Users can insert their own profile"
on public.profiles for insert
to authenticated
with check ((select auth.uid()) = id);

create policy "Users can update their own profile"
on public.profiles for update
to authenticated
using ((select auth.uid()) = id)
with check ((select auth.uid()) = id);

create policy "Likes are visible to everyone"
on public.media_likes for select
to anon, authenticated
using (true);

create policy "Users can like as themselves"
on public.media_likes for insert
to authenticated
with check ((select auth.uid()) = user_id);

create policy "Users can remove their own likes"
on public.media_likes for delete
to authenticated
using ((select auth.uid()) = user_id);

create policy "Comments are visible to everyone"
on public.media_comments for select
to anon, authenticated
using (true);

create policy "Users can comment as themselves"
on public.media_comments for insert
to authenticated
with check ((select auth.uid()) = user_id);

create policy "Users can delete their own comments"
on public.media_comments for delete
to authenticated
using ((select auth.uid()) = user_id);

create policy "Shares are visible to everyone"
on public.media_shares for select
to anon, authenticated
using (true);

create policy "Signed in users can log shares"
on public.media_shares for insert
to authenticated
with check ((select auth.uid()) = user_id);

insert into storage.buckets (id, name, public)
values ('avatars', 'avatars', true)
on conflict (id) do update set public = excluded.public;

create policy "Avatar images are public"
on storage.objects for select
to anon, authenticated
using (bucket_id = 'avatars');

create policy "Users can upload their own avatar"
on storage.objects for insert
to authenticated
with check (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
);

create policy "Users can update their own avatar"
on storage.objects for update
to authenticated
using (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
)
with check (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
);
