# Architecture

Browser (React/Vite) -> Cloudflare edge -> Hono Worker API -> Supabase Auth/Postgres.

The browser uses only public configuration. The Worker holds server-only secrets. Scan input is processed transiently; no raw scan data is stored by default. Threat intelligence must be integrated through replaceable provider adapters with license/usage checks. Current detection is heuristic only and must communicate uncertainty.

Planned next modules: Supabase Auth screens, account history with explicit consent, moderated reporting queue, verified alert publishing, admin MFA/RBAC, Turnstile, global rate limiting, provider adapters, audit dashboard, tests and accessibility review.
