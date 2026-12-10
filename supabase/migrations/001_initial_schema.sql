-- MATH PLUS initial schema
-- Run in Supabase SQL Editor. Never put a service-role key in the Android app.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  role text not null default 'student' check (role in ('teacher','student')),
  created_at timestamptz not null default now()
);

create or replace function public.create_profile_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  insert into public.profiles (id, display_name, role)
  values (
    new.id,
    coalesce(nullif(new.raw_user_meta_data->>'display_name',''), split_part(coalesce(new.email,''),'@',1)),
    'student'
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_math_plus on auth.users;
create trigger on_auth_user_created_math_plus
after insert on auth.users
for each row execute procedure public.create_profile_for_new_user();

create or replace function public.is_teacher()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'teacher'
  );
$$;

create table if not exists public.classrooms (
  id uuid primary key default gen_random_uuid(),
  teacher_id uuid not null references public.profiles(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 100),
  join_code text not null unique default upper(substr(encode(gen_random_bytes(6),'hex'),1,8)),
  created_at timestamptz not null default now()
);

create table if not exists public.classroom_members (
  classroom_id uuid not null references public.classrooms(id) on delete cascade,
  student_id uuid not null references public.profiles(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (classroom_id, student_id)
);

create table if not exists public.assignments (
  id uuid primary key default gen_random_uuid(),
  classroom_id uuid not null references public.classrooms(id) on delete cascade,
  teacher_id uuid not null references public.profiles(id) on delete cascade,
  title text not null check (char_length(title) between 1 and 160),
  payload jsonb not null default '{}'::jsonb,
  is_published boolean not null default false,
  due_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.results (
  id uuid primary key default gen_random_uuid(),
  assignment_id uuid not null references public.assignments(id) on delete cascade,
  student_id uuid not null references public.profiles(id) on delete cascade,
  score integer not null check (score >= 0),
  max_score integer not null check (max_score > 0 and score <= max_score),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists classroom_members_student_idx on public.classroom_members(student_id);
create index if not exists assignments_classroom_idx on public.assignments(classroom_id, created_at desc);
create index if not exists results_assignment_student_idx on public.results(assignment_id, student_id, created_at desc);

create or replace function public.owns_classroom(target_classroom uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.classrooms c
    where c.id = target_classroom and c.teacher_id = (select auth.uid())
  );
$$;

create or replace function public.is_classroom_member(target_classroom uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.classroom_members m
    where m.classroom_id = target_classroom and m.student_id = (select auth.uid())
  );
$$;

create or replace function public.join_classroom(p_join_code text)
returns table (classroom_id uuid, classroom_name text)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  target public.classrooms%rowtype;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;

  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'student'
  ) then
    raise exception 'Only student accounts can join a classroom';
  end if;

  select * into target
  from public.classrooms c
  where c.join_code = upper(trim(p_join_code));

  if not found then
    raise exception 'Invalid classroom code';
  end if;

  insert into public.classroom_members (classroom_id, student_id)
  values (target.id, auth.uid())
  on conflict (classroom_id, student_id) do nothing;

  return query select target.id, target.name;
end;
$$;

alter table public.profiles enable row level security;
alter table public.classrooms enable row level security;
alter table public.classroom_members enable row level security;
alter table public.assignments enable row level security;
alter table public.results enable row level security;

drop policy if exists "profiles_read_self_or_teacher" on public.profiles;
create policy "profiles_read_self_or_teacher"
on public.profiles for select to authenticated
using (
  id = (select auth.uid())
  or exists (
    select 1
    from public.classroom_members m
    join public.classrooms c on c.id = m.classroom_id
    where m.student_id = profiles.id and c.teacher_id = (select auth.uid())
  )
);

drop policy if exists "profiles_update_own_name" on public.profiles;
create policy "profiles_update_own_name"
on public.profiles for update to authenticated
using (id = (select auth.uid()))
with check (id = (select auth.uid()) and role = 'student');

drop policy if exists "classrooms_read_teacher_or_member" on public.classrooms;
create policy "classrooms_read_teacher_or_member"
on public.classrooms for select to authenticated
using (teacher_id = (select auth.uid()) or public.is_classroom_member(id));

drop policy if exists "classrooms_insert_teacher" on public.classrooms;
create policy "classrooms_insert_teacher"
on public.classrooms for insert to authenticated
with check (teacher_id = (select auth.uid()) and public.is_teacher());

drop policy if exists "classrooms_update_teacher" on public.classrooms;
create policy "classrooms_update_teacher"
on public.classrooms for update to authenticated
using (teacher_id = (select auth.uid()) and public.is_teacher())
with check (teacher_id = (select auth.uid()) and public.is_teacher());

drop policy if exists "classrooms_delete_teacher" on public.classrooms;
create policy "classrooms_delete_teacher"
on public.classrooms for delete to authenticated
using (teacher_id = (select auth.uid()) and public.is_teacher());

drop policy if exists "members_read_self_or_teacher" on public.classroom_members;
create policy "members_read_self_or_teacher"
on public.classroom_members for select to authenticated
using (student_id = (select auth.uid()) or public.owns_classroom(classroom_id));

drop policy if exists "members_teacher_remove" on public.classroom_members;
create policy "members_teacher_remove"
on public.classroom_members for delete to authenticated
using (public.owns_classroom(classroom_id));

drop policy if exists "assignments_read_class" on public.assignments;
create policy "assignments_read_class"
on public.assignments for select to authenticated
using (
  teacher_id = (select auth.uid())
  or (is_published and public.is_classroom_member(classroom_id))
);

drop policy if exists "assignments_insert_teacher" on public.assignments;
create policy "assignments_insert_teacher"
on public.assignments for insert to authenticated
with check (
  teacher_id = (select auth.uid())
  and public.is_teacher()
  and public.owns_classroom(classroom_id)
);

drop policy if exists "assignments_update_teacher" on public.assignments;
create policy "assignments_update_teacher"
on public.assignments for update to authenticated
using (teacher_id = (select auth.uid()) and public.is_teacher() and public.owns_classroom(classroom_id))
with check (teacher_id = (select auth.uid()) and public.is_teacher() and public.owns_classroom(classroom_id));

drop policy if exists "assignments_delete_teacher" on public.assignments;
create policy "assignments_delete_teacher"
on public.assignments for delete to authenticated
using (teacher_id = (select auth.uid()) and public.is_teacher() and public.owns_classroom(classroom_id));

drop policy if exists "results_read_student_or_teacher" on public.results;
create policy "results_read_student_or_teacher"
on public.results for select to authenticated
using (
  student_id = (select auth.uid())
  or exists (
    select 1 from public.assignments a
    where a.id = results.assignment_id and a.teacher_id = (select auth.uid())
  )
);

drop policy if exists "results_insert_own_published_assignment" on public.results;
create policy "results_insert_own_published_assignment"
on public.results for insert to authenticated
with check (
  student_id = (select auth.uid())
  and exists (
    select 1
    from public.assignments a
    join public.classroom_members m on m.classroom_id = a.classroom_id
    where a.id = assignment_id
      and a.is_published
      and m.student_id = (select auth.uid())
  )
);

revoke all on function public.join_classroom(text) from public;
grant execute on function public.join_classroom(text) to authenticated;
grant execute on function public.is_teacher() to authenticated;
grant execute on function public.owns_classroom(uuid) to authenticated;
grant execute on function public.is_classroom_member(uuid) to authenticated;

-- Teacher bootstrap (run manually after the teacher signs up):
-- update public.profiles
-- set role = 'teacher'
-- where id = (select id from auth.users where email = 'TEACHER_EMAIL_HERE');
