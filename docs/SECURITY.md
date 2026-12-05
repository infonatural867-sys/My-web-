# SafeBondhu Security Notes

- Never expose Supabase service-role credentials in the browser.
- Enable RLS on every exposed table; this migration enables RLS and deliberately omits client admin/moderation write policies.
- The initial profile role column must be provisioned/changed only by a trusted administrative process. Add a database trigger or protected server-side role assignment before enabling production auth.
- Add MFA for moderators/admins and enforce authorization on every privileged endpoint.
- The initial Worker in-memory rate limiter is per-isolate and is not a global production rate limiter. Replace with Cloudflare Rate Limiting/WAF or a durable shared counter before launch.
- Do not fetch arbitrary user-supplied URLs. This service only parses submitted URLs and does not make outbound requests to them (SSRF mitigation).
- Do not log submitted message, phone, UPI ID, or URL values. Current scan route does not persist them.
- Add Turnstile verification for anonymous high-volume endpoints before launch.
- Add CSP, dependency scanning, secret scanning, backups, retention/deletion workflows, and security tests before production.
- Never label a person or phone number a scammer solely from unverified community reports.
