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
   $rateLimit = new RateLimitMiddleware(new FileRateLimitStore($root . '/var/rate-limit/login.json'), $responseFactory, limit: 5, windowSeconds: 60);
   ```

   `FileRateLimitStore` is the store for an HTTP server (PHP-FPM, CGI, PHP's built-in server): it counts in a local file the server can write, and creates its directory. One file per limiter: two that share a store add up each other's requests. `InMemoryRateLimitStore` counts only as long as its instance lives, so use it in unit tests or in a single process that stays alive. Under those servers each request starts from zero and `429` never comes.
4. Declare the limiter before the middleware that authenticates or validates a signature when `429` must answer first. A Milpa app runs middlewares in declaration order, and requests refused before reaching the limiter are never counted.
5. On safe requests to opted-in stateful routes, render `$request->getAttribute(CsrfMiddleware::TOKEN_ATTRIBUTE)` into HTML forms or send it via `X-CSRF-Token`.

## HTTP middleware wiring

Calling `$container->registerService(RateLimitMiddleware::class, $rateLimit)` in `Plugin::boot()`
only makes the limiter available for lookup. It never runs on HTTP requests unless you attach it
to `Route::$middleware` or list it in `config/http.php`. Both accept a registered class name or a
PSR-15 middleware instance. Choose one scope to avoid counting a request twice.

**Per route.** Import `Milpa\Http\Routing\Route` and `Milpa\WebSecurity\RateLimitMiddleware` in your
plugin. In `Milpa\Runtime\Http\RouteProviderInterface::routes()`, wrap the routes that share the limiter.

```php
public function routes(): array
{
    return Route::behind(
        [RateLimitMiddleware::class],
        Route::post('/login', [LoginController::class, 'store']),
    );
}
```

**Global.** To run the limiter before routing, add it to the middleware list in `config/http.php`.
Keep any other settings in the returned array.

```php
use Milpa\WebSecurity\RateLimitMiddleware;

return [
    'middleware' => [RateLimitMiddleware::class],
];
```

## Invariants

- Unopted paths excluded by `PathMatcher` receive zero `Set-Cookie` headers, zero CSRF checks, and zero rate-limit store hits.
- `__Host-` session cookies require `secure: true` and `path: '/'`; `SameSite=None` requires `secure: true`.
- Unsafe HTTP methods fail closed with `403` when the CSRF token is missing or mismatches (`hash_equals`).
- Excess requests fail closed with `429 Too Many Requests` carrying `Retry-After` and `X-RateLimit-*`.
