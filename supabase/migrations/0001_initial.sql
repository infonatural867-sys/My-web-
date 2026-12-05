-- SafeBondhu initial schema. Apply in Supabase SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text check (char_length(display_name) <= 80),
  role text not null default 'user' check (role in ('user','moderator','admin')),
  status text not null default 'active' check (status in ('active','suspended')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.scam_categories (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  name_bn text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.scam_reports (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references public.profiles(id) on delete set null,
  category_id uuid references public.scam_categories(id) on delete set null,
  description text not null check (char_length(description) between 20 and 3000),
  evidence_reference text check (char_length(evidence_reference) <= 500),
  status text not null default 'pending' check (status in ('pending','under_review','verified','rejected','closed')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.report_reviews (
  id uuid primary key default gen_random_uuid(),
  report_id uuid not null references public.scam_reports(id) on delete cascade,
  moderator_id uuid not null references public.profiles(id),
  decision text not null check (decision in ('verified','rejected','needs_info')),
  note text check (char_length(note) <= 2000),
  reviewed_at timestamptz not null default now()
);

create table if not exists public.safety_guides (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  status text not null default 'draft' check (status in ('draft','published','archived')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.guide_translations (
  id uuid primary key default gen_random_uuid(),
  guide_id uuid not null references public.safety_guides(id) on delete cascade,
  language text not null check (language in ('bn','hi','en')),
  title text not null check (char_length(title) <= 180),
  content text not null,
  unique(guide_id, language)
);

create table if not exists public.admin_audit_logs (
  id uuid primary key default gen_random_uuid(),
  admin_id uuid references public.profiles(id) on delete set null,
  action text not null check (char_length(action) <= 120),
  target_type text check (char_length(target_type) <= 80),
  target_id text check (char_length(target_id) <= 120),
  created_at timestamptz not null default now()
);

create index if not exists scam_reports_status_created_idx on public.scam_reports(status, created_at desc);
create index if not exists scam_reports_user_created_idx on public.scam_reports(user_id, created_at desc);
create index if not exists guide_translations_language_idx on public.guide_translations(language);

alter table public.profiles enable row level security;
alter table public.scam_categories enable row level security;
alter table public.scam_reports enable row level security;
alter table public.report_reviews enable row level security;
alter table public.safety_guides enable row level security;
alter table public.guide_translations enable row level security;
alter table public.admin_audit_logs enable row level security;

create policy "users read own profile" on public.profiles for select to authenticated using (auth.uid() = id);
-- Prevent authenticated users from changing their own role. Trusted service-role
-- operations (auth.uid() is null) may provision roles after server-side authorization.
create or replace function public.prevent_self_role_change()
returns trigger language plpgsql security definer set search_path = public
as $
begin
  if auth.uid() is not null and new.role is distinct from old.role then
    raise exception 'profile role changes require privileged administration';
  end if;
  return new;
end;
$;
drop trigger if exists profiles_prevent_self_role_change on public.profiles;
create trigger profiles_prevent_self_role_change
before update on public.profiles
for each row execute function public.prevent_self_role_change();

create policy "users update own display name" on public.profiles
for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);
create policy "public read categories" on public.scam_categories for select to anon, authenticated using (true);
create policy "users create own reports" on public.scam_reports for insert to authenticated with check (auth.uid() = user_id and status = 'pending');
create policy "users read own reports" on public.scam_reports for select to authenticated using (auth.uid() = user_id);
create policy "published guides visible" on public.safety_guides for select to anon, authenticated using (status = 'published');
create policy "published translations visible" on public.guide_translations for select to anon, authenticated using (exists (select 1 from public.safety_guides g where g.id = guide_id and g.status = 'published'));
-- No client write policies for reviews, audit logs, roles, or moderation status.
-- Admin actions must go through a separately authenticated server endpoint with MFA/RBAC.
