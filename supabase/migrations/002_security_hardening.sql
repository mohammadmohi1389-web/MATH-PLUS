-- MATH PLUS security hardening
-- Keep privileged helpers outside the exposed public API schema.
create schema if not exists private;
revoke all on schema private from public;
revoke all on schema private from anon;
grant usage on schema private to authenticated;

create or replace function private.is_teacher()
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'teacher'
  );
$$;

create or replace function private.owns_classroom(target_classroom uuid)
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.classrooms c
    where c.id = target_classroom and c.teacher_id = (select auth.uid())
  );
$$;

create or replace function private.is_classroom_member(target_classroom uuid)
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.classroom_members m
    where m.classroom_id = target_classroom and m.student_id = (select auth.uid())
  );
$$;

create or replace function private.join_classroom_impl(p_join_code text)
returns table (classroom_id uuid, classroom_name text)
language plpgsql
security definer
set search_path = ''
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

-- Public API wrapper is SECURITY INVOKER; privileged work remains in private schema.
drop function if exists public.join_classroom(text);
create function public.join_classroom(p_join_code text)
returns table (classroom_id uuid, classroom_name text)
language sql
security invoker
set search_path = ''
as $$
  select * from private.join_classroom_impl(p_join_code);
$$;

revoke all on function private.is_teacher() from public, anon;
revoke all on function private.owns_classroom(uuid) from public, anon;
revoke all on function private.is_classroom_member(uuid) from public, anon;
revoke all on function private.join_classroom_impl(text) from public, anon;
grant execute on function private.is_teacher() to authenticated;
grant execute on function private.owns_classroom(uuid) to authenticated;
grant execute on function private.is_classroom_member(uuid) to authenticated;
grant execute on function private.join_classroom_impl(text) to authenticated;
revoke all on function public.join_classroom(text) from public, anon;
grant execute on function public.join_classroom(text) to authenticated;

-- Trigger functions are not API endpoints; triggers can continue to invoke them.
revoke all on function public.create_profile_for_new_user() from public, anon, authenticated;

-- Replace policies to use the private helper functions.
drop policy if exists "classrooms_read_teacher_or_member" on public.classrooms;
create policy "classrooms_read_teacher_or_member"
on public.classrooms for select to authenticated
using (teacher_id = (select auth.uid()) or private.is_classroom_member(id));

drop policy if exists "classrooms_insert_teacher" on public.classrooms;
create policy "classrooms_insert_teacher"
on public.classrooms for insert to authenticated
with check (teacher_id = (select auth.uid()) and private.is_teacher());

drop policy if exists "classrooms_update_teacher" on public.classrooms;
create policy "classrooms_update_teacher"
on public.classrooms for update to authenticated
using (teacher_id = (select auth.uid()) and private.is_teacher())
with check (teacher_id = (select auth.uid()) and private.is_teacher());

drop policy if exists "classrooms_delete_teacher" on public.classrooms;
create policy "classrooms_delete_teacher"
on public.classrooms for delete to authenticated
using (teacher_id = (select auth.uid()) and private.is_teacher());

drop policy if exists "members_read_self_or_teacher" on public.classroom_members;
create policy "members_read_self_or_teacher"
on public.classroom_members for select to authenticated
using (student_id = (select auth.uid()) or private.owns_classroom(classroom_id));

drop policy if exists "members_teacher_remove" on public.classroom_members;
create policy "members_teacher_remove"
on public.classroom_members for delete to authenticated
using (private.owns_classroom(classroom_id));

drop policy if exists "assignments_insert_teacher" on public.assignments;
create policy "assignments_insert_teacher"
on public.assignments for insert to authenticated
with check (
  teacher_id = (select auth.uid())
  and private.is_teacher()
  and private.owns_classroom(classroom_id)
);

drop policy if exists "assignments_update_teacher" on public.assignments;
create policy "assignments_update_teacher"
on public.assignments for update to authenticated
using (teacher_id = (select auth.uid()) and private.is_teacher() and private.owns_classroom(classroom_id))
with check (teacher_id = (select auth.uid()) and private.is_teacher() and private.owns_classroom(classroom_id));

drop policy if exists "assignments_delete_teacher" on public.assignments;
create policy "assignments_delete_teacher"
on public.assignments for delete to authenticated
using (teacher_id = (select auth.uid()) and private.is_teacher() and private.owns_classroom(classroom_id));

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

-- Tight table privileges: anon has no direct access; authenticated users get only needed operations.
revoke all on table public.profiles, public.classrooms, public.classroom_members, public.assignments, public.results from anon;
revoke all on table public.profiles, public.classrooms, public.classroom_members, public.assignments, public.results from authenticated;

grant select on public.profiles to authenticated;
grant update (display_name) on public.profiles to authenticated;

grant select, insert, update, delete on public.classrooms to authenticated;
grant select, delete on public.classroom_members to authenticated;
grant select, insert, update, delete on public.assignments to authenticated;
grant select, insert on public.results to authenticated;

-- Ensure the profile update policy cannot change authorization role.
drop policy if exists "profiles_update_own_name" on public.profiles;
create policy "profiles_update_own_name"
on public.profiles for update to authenticated
using (id = (select auth.uid()))
with check (id = (select auth.uid()));

-- Disable the superseded exposed helper RPCs from the initial schema.
revoke all on function public.is_teacher() from public, anon, authenticated;
revoke all on function public.owns_classroom(uuid) from public, anon, authenticated;
revoke all on function public.is_classroom_member(uuid) from public, anon, authenticated;
