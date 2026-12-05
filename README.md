# SafeBondhu

বাংলাভাষী ডিজিটাল নিরাপত্তা সহায়ক — India-first, Bengali-first.

## Stack
- React + TypeScript + Vite
- Tailwind CSS (utility classes are not required by the starter UI; CSS is local)
- Cloudflare Workers + Hono API
- Supabase PostgreSQL + Auth (RLS migration included)

## Local development
1. `npm install`
2. Copy `.env.example` to `.env.local` and set the public Supabase URL/key only when auth is enabled.
3. `npm run dev`

## Worker
1. `cd worker && npm install`
2. Configure Worker secrets with `wrangler secret put SUPABASE_URL` and `wrangler secret put SUPABASE_SERVICE_ROLE_KEY`.
3. `npm run deploy:worker`

Never put a Supabase service-role key in frontend variables or commit secrets.

## Database
Apply `supabase/migrations/0001_initial.sql` in the Supabase SQL editor. Review policies before production use.

## Important limitations
The first version uses transparent local heuristics, not a live threat-intelligence feed. “No known threat found” does not mean safe. URL checks never fetch submitted URLs, preventing arbitrary-URL SSRF. Do not use this as a substitute for official cybercrime reporting or emergency services.

Official India resources:
- Cybercrime helpline: **1930**
- https://cybercrime.gov.in/
- https://sancharsaathi.gov.in/
- https://www.cert-in.org.in/

## Deployment
Build the frontend with `npm run build`. Deploy `dist/` as Cloudflare Pages/Workers Static Assets and deploy the Hono API Worker separately or through the included Worker configuration. Set environment variables only in the hosting dashboard.

## Project status
Starter implementation committed. Before public launch, configure Supabase, add authentication/MFA and admin RBAC, connect a permitted threat-intelligence provider, run security tests, and review privacy/legal content.
