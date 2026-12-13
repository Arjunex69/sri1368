-- SRI1368 secure initial schema
-- Apply only to the dedicated SRI1368 project. No existing tables are dropped.
create extension if not exists pgcrypto;

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  phone text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.members (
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
  updated_at timestamptz not null default now(),
  check ((latitude is null and longitude is null) or (latitude between -90 and 90 and longitude between -180 and 180))
);
create index members_korwil_idx on public.members(korwil);
create index members_status_idx on public.members(status);
create index members_user_id_idx on public.members(user_id);

create table public.mayday_alerts (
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
  resolved_at timestamptz,
  check ((latitude is null and longitude is null) or (latitude between -90 and 90 and longitude between -180 and 180))
);
create index mayday_active_idx on public.mayday_alerts(status, created_at desc);
create index mayday_sender_idx on public.mayday_alerts(sender_id);

create table public.crossing_notices (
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
  created_at timestamptz not null default now(),
  check ((latitude is null and longitude is null) or (latitude between -90 and 90 and longitude between -180 and 180))
);
create index crossing_status_idx on public.crossing_notices(status, created_at desc);

create table public.gallery_items (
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
create index gallery_moderation_idx on public.gallery_items(moderation_status, created_at desc);

-- Store non-secret client configuration only. Never put API secrets in this table.
create table public.app_settings (
  key text primary key,
  value jsonb not null default '{}'::jsonb,
  updated_by uuid references auth.users(id),
  updated_at timestamptz not null default now()
);

-- Only trusted server-assigned app_metadata may grant staff roles.
create or replace function public.app_role()
returns text
language sql
stable
set search_path = ''
as $$
  select coalesce(auth.jwt() -> 'app_metadata' ->> 'role', 'MEMBER')
$$;

create or replace function public.app_korwil()
returns text
language sql
stable
set search_path = ''
as $$
  select auth.jwt() -> 'app_metadata' ->> 'korwil'
$$;

alter table public.profiles enable row level security;
alter table public.members enable row level security;
alter table public.mayday_alerts enable row level security;
alter table public.crossing_notices enable row level security;
alter table public.gallery_items enable row level security;
alter table public.app_settings enable row level security;

create policy profiles_select_self_or_central
on public.profiles for select to authenticated
using (id = (select auth.uid()) or public.app_role() in ('SUPER_ADMIN','KETUM'));
create policy profiles_insert_self
on public.profiles for insert to authenticated
with check (id = (select auth.uid()));
create policy profiles_update_self
on public.profiles for update to authenticated
using (id = (select auth.uid()))
with check (id = (select auth.uid()));

-- Member PII is intentionally limited to the member and authorized officers.
-- Public/member directory will use a separate, minimal projection in a later step.
create policy members_select_self_or_authorized_officer
on public.members for select to authenticated
using (
  user_id = (select auth.uid())
  or public.app_role() in ('SUPER_ADMIN','KETUM')
  or (public.app_role() = 'KORWIL' and korwil = public.app_korwil())
);
create policy members_insert_self_pending
on public.members for insert to authenticated
with check (
  user_id = (select auth.uid())
  and status = 'PENDING'
  and not korwil_approved
  and not ketum_approved
  and nra is null
);

create policy mayday_select_sender_or_relevant_officer
on public.mayday_alerts for select to authenticated
using (
  sender_id = (select auth.uid())
  or public.app_role() in ('SUPER_ADMIN','KETUM')
  or (public.app_role() = 'KORWIL' and korwil = public.app_korwil())
);
create policy mayday_insert_self
on public.mayday_alerts for insert to authenticated
with check (sender_id = (select auth.uid()));
create policy mayday_update_sender_or_officer
on public.mayday_alerts for update to authenticated
using (
  sender_id = (select auth.uid())
  or public.app_role() in ('SUPER_ADMIN','KETUM')
  or (public.app_role() = 'KORWIL' and korwil = public.app_korwil())
)
with check (
  sender_id = (select auth.uid())
  or public.app_role() in ('SUPER_ADMIN','KETUM')
  or (public.app_role() = 'KORWIL' and korwil = public.app_korwil())
);

create policy crossing_select_owner_or_relevant_officer
on public.crossing_notices for select to authenticated
using (
  created_by = (select auth.uid())
  or public.app_role() in ('SUPER_ADMIN','KETUM')
  or (public.app_role() = 'KORWIL' and (origin = public.app_korwil() or target = public.app_korwil()))
);
create policy crossing_insert_self
on public.crossing_notices for insert to authenticated
with check (created_by = (select auth.uid()));
create policy crossing_update_owner_or_relevant_officer
on public.crossing_notices for update to authenticated
using (
  created_by = (select auth.uid())
  or public.app_role() in ('SUPER_ADMIN','KETUM')
  or (public.app_role() = 'KORWIL' and (origin = public.app_korwil() or target = public.app_korwil()))
)
with check (
  created_by = (select auth.uid())
  or public.app_role() in ('SUPER_ADMIN','KETUM')
  or (public.app_role() = 'KORWIL' and (origin = public.app_korwil() or target = public.app_korwil()))
);

create policy gallery_select_approved_or_owner_or_officer
on public.gallery_items for select to authenticated
using (
  moderation_status = 'APPROVED'
  or created_by = (select auth.uid())
  or public.app_role() in ('SUPER_ADMIN','KETUM')
  or (public.app_role() = 'KORWIL' and korwil = public.app_korwil())
);
create policy gallery_insert_self_pending
on public.gallery_items for insert to authenticated
with check (created_by = (select auth.uid()) and moderation_status = 'PENDING');

create policy settings_select_authenticated_central
on public.app_settings for select to authenticated
using (public.app_role() in ('SUPER_ADMIN','KETUM'));
create policy settings_write_super_admin
on public.app_settings for all to authenticated
using (public.app_role() = 'SUPER_ADMIN')
with check (public.app_role() = 'SUPER_ADMIN');

-- API exposure is explicit; RLS remains the row-level security boundary.
grant usage on schema public to authenticated;
grant select, insert, update on public.profiles to authenticated;
grant select, insert on public.members to authenticated;
grant select, insert, update on public.mayday_alerts to authenticated;
grant select, insert, update on public.crossing_notices to authenticated;
grant select, insert on public.gallery_items to authenticated;
grant select, insert, update, delete on public.app_settings to authenticated;

comment on table public.members is 'Contains personal and emergency contact data; RLS restricts access to owner and authorized officers. Do not expose directly as a public directory.';
comment on table public.app_settings is 'Client-readable configuration only; do not store secrets.';
