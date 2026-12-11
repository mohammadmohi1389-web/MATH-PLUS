# MATH PLUS

Persian math-practice game with Supabase authentication, online classrooms, assignments, and results.

## Web app
The app is in `index.html`; Capacitor's Android web assets are in `www/index.html`.

## Backend
Supabase Auth + PostgreSQL with Row Level Security. The client uses only the public publishable key. Never put a Supabase service-role or secret key in this repository or APK.

Database migrations:
- `supabase/migrations/001_initial_schema.sql`
- `supabase/migrations/002_security_hardening.sql`

## Android APK
GitHub Actions workflow: **Build MATH PLUS APK**.
Open the repository's Actions tab, select the workflow, and choose **Run workflow**. After a successful run, download the `MATH-PLUS-debug-apk` artifact.

This workflow builds a debug APK for testing. A Play Store production release needs a separately signed release build.
