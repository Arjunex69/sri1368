# SRI1368 — Website + PWA + Android starter

This repository contains the SRI1368 application starter, preserving the uploaded HTML interface while adding PWA support and an initial Supabase schema.

## Included
- `index.html`: original SRI1368 interface (to be committed in the next upload step).
- `manifest.webmanifest` and `sw.js`: installable PWA metadata and conservative app-shell caching. API/auth requests are not cached.
- `supabase/migrations/202612130001_sri1368_initial_schema.sql`: initial schema and row-level security policies.
- `.env.example`: frontend configuration placeholders. Never put a Supabase service-role key in browser code.
- `android-wrapper/`: Android packaging notes for the later Capacitor stage.

## Important status
The original HTML still uses local demo storage and a simulated admin PIN. Remote Supabase authentication and synchronization are not wired yet. Do not use this starter for real member data until authentication, role authorization, data synchronization, and security testing are complete. Remove demo personal details and the default PIN before public release.

Production roles must be assigned through a trusted server-side process into JWT `app_metadata`; never trust a browser role selector or editable `user_metadata`.

## Deploy
1. Create a dedicated Supabase project for SRI1368 (do not reuse unrelated projects).
2. Review and apply the SQL migration.
3. Configure the real Supabase URL and publishable key during the integration stage. Never use `service_role` in frontend code.
4. Publish this folder to an HTTPS static host.
5. Test installation, refresh, offline shell, camera, geolocation, QR scanner, and every workflow.

## Android APK
Capacitor Android packaging is a later stage. A signed APK/AAB is not included yet because app identity and signing details have not been finalized.

## Data protection
The app handles phone numbers, emergency contacts, membership identity, and location. Collect location only with clear consent and only when needed. The RLS migration is an initial security boundary and must be tested against the actual role/Korwil matrix before production.
