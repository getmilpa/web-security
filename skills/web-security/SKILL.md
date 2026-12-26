---
name: web-security
description: Compose PSR-15 CSRF protection, hardened session cookies, and injected-store rate limiting without adding cookies or state to unopted routes using milpa/web-security.
---

# Using `milpa/web-security`

`milpa/web-security` provides three composable PSR-15 middlewares (`Milpa\WebSecurity\*`) that protect opted-in web routes while leaving stateless endpoints completely untouched.

## Core Pattern

1. Define an explicit `Milpa\WebSecurity\PathMatcher(onlyPrefixes: ['/<prefix>'], excludePaths: ['/<stateless>'])`. Entries are literal text and cover what is below them; for a route with a `{parameter}`, write the part before it.
2. Attach `CsrfMiddleware` (with a `CsrfTokenStoreInterface`), `SessionHardeningMiddleware` (with `SessionCookiePolicy`), and `RateLimitMiddleware` (with a `RateLimitStoreInterface`).
3. On safe requests to opted-in stateful routes, render `$request->getAttribute(CsrfMiddleware::TOKEN_ATTRIBUTE)` into HTML forms or send it via `X-CSRF-Token`.

## Invariants

- Unopted paths excluded by `PathMatcher` receive zero `Set-Cookie` headers, zero CSRF checks, and zero rate-limit store hits.
- `__Host-` session cookies require `secure: true` and `path: '/'`; `SameSite=None` requires `secure: true`.
- Unsafe HTTP methods fail closed with `403` when the CSRF token is missing or mismatches (`hash_equals`).
- Excess requests fail closed with `429 Too Many Requests` carrying `Retry-After` and `X-RateLimit-*`.
