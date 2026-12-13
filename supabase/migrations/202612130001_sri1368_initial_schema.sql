-- SRI1368 initial schema. Apply only to a dedicated SRI1368 Supabase project.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  phone text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.members (
  id uuid primary key default gen_random_uuid(),
  user_id uuid unique references auth.users(id) on delete set null,
  nra text unique,
  name text not null,
  nickname text not null,
  korwil text not null,
  blood text,
  bike text,
  plate text,
  phone text,
  emergency_contact text,
  photo_url text,
  status text not null default 'PENDING' check (status in ('PENDING','ACTIVE','REJECTED','SUSPENDED')),
  korwil_approved boolean not null default false,
  korwil_approver uuid references auth.users(id),
  ketum_approved boolean not null default false,
  ketum_approver uuid references auth.users(id),
  verification_token text unique,
  latitude double precision,
  longitude double precision,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists members_korwil_idx on public.members(korwil);
create index if not exists members_status_idx on public.members(status);

create table if not exists public.mayday_alerts (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references auth.users(id) on delete cascade,
  member_id uuid references public.members(id) on delete set null,
  sender_label text not null,
  korwil text not null,
  alert_type text not null,
  location_desc text,
  latitude double precision,
  longitude double precision,
  status text not null default 'ACTIVE' check (status in ('ACTIVE','RESOLVED','CANCELLED')),
  responders uuid[] not null default '{}',
  created_at timestamptz not null default now(),
  resolved_at timestamptz
);
create index if not exists mayday_active_idx on public.mayday_alerts(status, created_at desc);

create table if not exists public.crossing_notices (
  id uuid primary key default gen_random_uuid(),
  created_by uuid not null references auth.users(id) on delete cascade,
  origin text not null,
  target text not null,
  leader text not null,
  member_count integer not null default 1 check (member_count > 0),
  route text,
  latitude double precision,
  longitude double precision,
  status text not null default 'ACTIVE' check (status in ('ACTIVE','COMPLETED','CANCELLED')),
  welcomed_by uuid[] not null default '{}',
  created_at timestamptz not null default now()
);

create table if not exists public.gallery_items (
  id uuid primary key default gen_random_uuid(),
  created_by uuid not null references auth.users(id) on delete cascade,
  media_type text not null check (media_type in ('FOTO','VIDEO')),
  korwil text not null,
  title text not null,
  description text,
  media_url text not null,
  thumbnail_url text,
  moderation_status text not null default 'PENDING' check (moderation_status in ('PENDING','APPROVED','REJECTED')),
  likes_count integer not null default 0 check (likes_count >= 0),
  created_at timestamptz not null default now()
);

create table if not exists public.app_settings (
  key text primary key,
  value jsonb not null default '{}'::jsonb,
  updated_by uuid references auth.users(id),
  updated_at timestamptz not null default now()
);

-- Authorization uses trusted app_metadata claims, set only by a trusted server process.
create or replace function public.app_role()
returns text language sql stable
as $$ select coalesce(auth.jwt() -> 'app_metadata' ->> 'role', 'MEMBER') $$;
create or replace function public.app_korwil()
returns text language sql stable
as $$ select auth.jwt() -> 'app_metadata' ->> 'korwil' $$;

alter table public.profiles enable row level security;
alter table public.members enable row level security;
alter table public.mayday_alerts enable row level security;
alter table public.crossing_notices enable row level security;
alter table public.gallery_items enable row level security;
alter table public.app_settings enable row level security;

create policy "profile read self or central admin" on public.profiles for select to authenticated
using (id = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM'));
create policy "profile update self" on public.profiles for update to authenticated
using (id = (select auth.uid())) with check (id = (select auth.uid()));
create policy "profile insert self" on public.profiles for insert to authenticated
with check (id = (select auth.uid()));

create policy "member read self and authorized officers" on public.members for select to authenticated
using (user_id = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM') or (public.app_role() = 'KORWIL' and korwil = public.app_korwil()) or status = 'ACTIVE');
create policy "member self registration" on public.members for insert to authenticated
with check (user_id = (select auth.uid()) and status = 'PENDING' and not korwil_approved and not ketum_approved);
-- Approval fields and NRA are not browser-updatable: add secure approval RPCs before production.
create policy "member delete central admin" on public.members for delete to authenticated
using (public.app_role() = 'SUPER_ADMIN');

create policy "mayday read signed in" on public.mayday_alerts for select to authenticated using (true);
create policy "mayday create self" on public.mayday_alerts for insert to authenticated with check (sender_id = (select auth.uid()));
create policy "mayday update sender or officer" on public.mayday_alerts for update to authenticated
using (sender_id = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM','KORWIL'))
with check (sender_id = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM','KORWIL'));

create policy "crossing read signed in" on public.crossing_notices for select to authenticated using (true);
create policy "crossing create self" on public.crossing_notices for insert to authenticated with check (created_by = (select auth.uid()));
create policy "crossing update owner or authorized korwil" on public.crossing_notices for update to authenticated
using (created_by = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM') or (public.app_role() = 'KORWIL' and target = public.app_korwil()))
with check (created_by = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM') or (public.app_role() = 'KORWIL' and target = public.app_korwil()));

create policy "gallery read approved or owner or admin" on public.gallery_items for select to authenticated
using (moderation_status = 'APPROVED' or created_by = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM','KORWIL'));
create policy "gallery create self pending" on public.gallery_items for insert to authenticated
with check (created_by = (select auth.uid()) and moderation_status = 'PENDING');
create policy "gallery moderate owner or authorized officer" on public.gallery_items for update to authenticated
using (created_by = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM') or (public.app_role() = 'KORWIL' and korwil = public.app_korwil()))
with check (created_by = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM') or (public.app_role() = 'KORWIL' and korwil = public.app_korwil()));
create policy "gallery delete owner or central admin" on public.gallery_items for delete to authenticated
using (created_by = (select auth.uid()) or public.app_role() = 'SUPER_ADMIN');

create policy "settings read authenticated" on public.app_settings for select to authenticated using (true);
create policy "settings write central admin" on public.app_settings for all to authenticated
using (public.app_role() = 'SUPER_ADMIN') with check (public.app_role() = 'SUPER_ADMIN');

grant select, insert, update, delete on public.profiles, public.members, public.mayday_alerts, public.crossing_notices, public.gallery_items, public.app_settings to authenticated;
-- No anonymous access is granted to member phone or emergency-contact fields.
