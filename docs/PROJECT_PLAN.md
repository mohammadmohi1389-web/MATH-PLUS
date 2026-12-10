# MATH PLUS — Project Plan

## Goal
A standalone Android math-practice app with teacher/student accounts and cross-device classroom synchronization.

## Planned architecture
- Android app: HTML game packaged as an APK.
- Backend: Supabase Auth and PostgreSQL with Row Level Security.
- GitHub: source code, build workflow, and APK releases.

## Security requirements
- Never put a Supabase service-role key in the app or repository.
- Use Supabase Auth for accounts; do not rely on a hardcoded teacher password.
- Enforce classroom, assignment, and result access with database Row Level Security.

## Implementation order
1. Review and adapt the existing HTML game for standalone browser/WebView use.
2. Design and validate the database schema and access policies.
3. Integrate Supabase authentication and synchronization.
4. Package the app for Android and build an APK with GitHub Actions.
5. Test teacher/student flows across separate devices.
