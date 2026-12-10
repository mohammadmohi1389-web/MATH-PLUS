# Supabase setup for MATH PLUS

This project uses Supabase Auth + PostgreSQL. The Android client must use only the project URL and publishable key. Never use a service-role or secret key in client code.

## 1. Apply the database schema

1. Open your Supabase project: https://supabase.com/dashboard/project/xfgnwqqjanywwgnigbbp
2. Open **SQL Editor**.
3. Open the repository file `supabase/migrations/001_initial_schema.sql`.
4. Copy the full SQL into a new SQL query and run it.
5. Confirm the query completes without errors.

## 2. Create the teacher account

1. In Supabase, open **Authentication → Users** and create/sign up the teacher account (or use the app sign-up flow once it is implemented).
2. After the account exists, open SQL Editor and run the following, replacing the email with the teacher's actual login email:

```sql
update public.profiles
set role = 'teacher'
where id = (
  select id from auth.users
  where email = 'TEACHER_EMAIL_HERE'
);
```

This promotion is an administrator action. Ordinary app users cannot promote themselves.

## 3. Student accounts and classroom joining

- Students create their own accounts through Supabase Auth.
- New accounts receive the `student` role automatically.
- A teacher creates a classroom and shares its generated join code.
- A signed-in student joins through the `join_classroom(p_join_code)` database function.
- Published assignments become visible to members of that classroom.

## 4. Client configuration

Use these client-side values in the app configuration:

- Project URL: `https://xfgnwqqjanywwgnigbbp.supabase.co`
- Publishable key: obtain it from **Project Settings → API Keys**.

The publishable key is intended for client apps; database Row Level Security is the protection boundary. Do not add a service-role key to GitHub, HTML, JavaScript, or the APK.

## 5. Current scope and testing

The schema provides profiles, classrooms, classroom membership, assignments, and results, with Row Level Security policies. It does not yet connect the existing game UI to these tables. The client integration and APK build are separate next steps.

Before production use, test with two separate accounts (one teacher and one student) and verify that each can access only their own class data. Scores submitted by a client are not tamper-proof; server-side validation is needed if scores are used for formal grading.
