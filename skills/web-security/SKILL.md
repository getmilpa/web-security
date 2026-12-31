---
name: web-security
description: Compose PSR-15 CSRF protection, hardened session cookies, and injected-store rate limiting without adding cookies or state to unopted routes using milpa/web-security.
---

# Using `milpa/web-security`

`milpa/web-security` provides three composable PSR-15 middlewares (`Milpa\WebSecurity\*`) that protect opted-in web routes while leaving stateless endpoints completely untouched.

## Core Pattern

1. Define an explicit `Milpa\WebSecurity\PathMatcher(onlyPrefixes: ['/<prefix>'], excludePaths: ['/<stateless>'])`. An entry is the path the route declares, `{placeholders}` included, and covers what is below it.
2. Attach `CsrfMiddleware` (with a `CsrfTokenStoreInterface`), `SessionHardeningMiddleware` (with `SessionCookiePolicy`), and `RateLimitMiddleware` (with a `RateLimitStoreInterface`).
3. Give each limiter a store that outlives the request:

   ```php
   new RateLimitMiddleware(new FileRateLimitStore($root . '/var/rate-limit/login.json'), $responseFactory, limit: 5, windowSeconds: 60);
   ```

   `FileRateLimitStore` is the store for an HTTP server (PHP-FPM, CGI, PHP's built-in server): it counts in a local file the server can write, and creates its directory. One file per limiter: two that share a store add up each other's requests. `InMemoryRateLimitStore` counts only as long as its instance lives, so use it in unit tests or in a single process that stays alive. Under those servers each request starts from zero and `429` never comes.
4. Declare the limiter before the middleware that authenticates or validates a signature when `429` must answer first. A Milpa app runs middlewares in declaration order, and requests refused before reaching the limiter are never counted.
5. On safe requests to opted-in stateful routes, render `$request->getAttribute(CsrfMiddleware::TOKEN_ATTRIBUTE)` into HTML forms or send it via `X-CSRF-Token`.

## Invariants

- Unopted paths excluded by `PathMatcher` receive zero `Set-Cookie` headers, zero CSRF checks, and zero rate-limit store hits.
- `__Host-` session cookies require `secure: true` and `path: '/'`; `SameSite=None` requires `secure: true`.
- Unsafe HTTP methods fail closed with `403` when the CSRF token is missing or mismatches (`hash_equals`).
- Excess requests fail closed with `429 Too Many Requests` carrying `Retry-After` and `X-RateLimit-*`.
