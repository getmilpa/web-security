<p align="center">
  <a href="https://github.com/getmilpa">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/getmilpa/core/main/art/lockup/milpa-lockup-v-color-dark.svg">
      <img src="https://raw.githubusercontent.com/getmilpa/core/main/art/lockup/milpa-lockup-v-color-light.svg" alt="Milpa" width="300">
    </picture>
  </a>
</p>

# Milpa Web Security

> Opt-in composable **PSR-15 web security middlewares** — synchronizer-token **CSRF**, hardened **session cookies and headers**, and injected-store **rate limiting** with zero cookies or state on unopted routes, PHPStan Level 8 clean.

[![CI](https://github.com/getmilpa/web-security/actions/workflows/ci.yml/badge.svg)](https://github.com/getmilpa/web-security/actions/workflows/ci.yml)
[![Packagist](https://img.shields.io/packagist/v/milpa/web-security.svg)](https://packagist.org/packages/milpa/web-security)
[![PHP](https://img.shields.io/badge/php-%E2%89%A5%208.3-777bb4.svg)](https://www.php.net/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-API%20reference-blue.svg)](https://getmilpa.github.io/web-security/)

## Install

```bash
composer require milpa/web-security
```

Or via Milpa's governed capability path:

```bash
php bin/coa capabilities:enable web-security --sign
```

## Quick Start

```php
use Milpa\WebSecurity\CsrfMiddleware;
use Milpa\WebSecurity\FileRateLimitStore;
use Milpa\WebSecurity\InMemoryCsrfTokenStore;
use Milpa\WebSecurity\PathMatcher;
use Milpa\WebSecurity\RateLimitMiddleware;
use Milpa\WebSecurity\SessionCookiePolicy;
use Milpa\WebSecurity\SessionHardeningMiddleware;

$webRoutes = new PathMatcher(onlyPrefixes: ['/<web-prefix>'], excludePaths: ['/<stateless-path>']);

$csrf = new CsrfMiddleware(new InMemoryCsrfTokenStore(), $responseFactory, matcher: $webRoutes);
$session = new SessionHardeningMiddleware(new SessionCookiePolicy(), matcher: $webRoutes);
$rateLimit = new RateLimitMiddleware(new FileRateLimitStore($root . '/var/rate-limit/web.json'), $responseFactory, limit: 60, windowSeconds: 60, matcher: $webRoutes);
```

Attach these instances [to individual routes or the global HTTP pipeline](skills/web-security/SKILL.md#http-middleware-wiring). Registering them in the container alone does not run them.

`FileRateLimitStore` keeps the count in a local file the web server can write, so it survives from one request to the next under PHP-FPM, CGI and PHP's built-in server. `InMemoryRateLimitStore` forgets it when the request ends: use it in unit tests, or in a single process that stays alive and keeps the same instance. Under those servers it never reaches the limit.

Stateless endpoints outside `$webRoutes` pass through with **`0` `Set-Cookie` headers**, **`0` CSRF tokens**, and **`0` rate-limit store writes**.

An entry is the path a route declares, and covers everything below it: `/account` covers `/account/settings` and not `/accounts`. A slash at either end makes no difference, and a whole segment written `{name}` stands for any one segment: `/units/{unit}/book` covers `/units/7/book` and leaves `/units` and `/units/health` alone. An exclusion begins with a slash; `/` excludes the root alone.

### A form served on your own machine

A session cookie carries `Secure`, and curl and some browsers drop it when it arrives over plain `http`: the form is served, and its `POST` answers `403 csrf_missing_session`. A policy can leave `Secure` out for this machine alone:

```php
new SessionCookiePolicy(cookieName: 'my_form', allowInsecureLoopback: true);
```

That reaches `http://localhost`, `http://127.0.0.1` and `http://[::1]`, on any port. Over `https`, and on every other host, the cookie keeps `Secure`. It is off by default, and a `__Host-` name, a `__Secure-` name or `SameSite=None` refuses it, because those cookies are never valid without `Secure`. Behind a proxy that serves `https`, pass on the host that was asked for: one that rewrites it to `127.0.0.1` makes every request look local.

### Whose requests share a limit

`RateLimitMiddleware` counts by client address. All the paths it covers share one count, so walking `/items/1`, `/items/2` and `/items/3` spends the same budget, and the store holds one bucket per address.

The address is `REMOTE_ADDR`. `X-Forwarded-For` and `Forwarded` are ignored, because the client can write them. Behind a proxy, `REMOTE_ADDR` is the proxy itself and every visitor shares one count: have the web server restore the real address, or pass a `keyResolver` that trusts only your proxy.

For a stricter limit on a prefix such as `/login`, add a second limiter with its own `PathMatcher` **and its own store**. A store counts by key alone, so two limiters that share one add up each other's requests.

```php
use Milpa\WebSecurity\FileRateLimitStore;

$site = new RateLimitMiddleware(new FileRateLimitStore($dir . '/site.json'), $responseFactory, limit: 300, windowSeconds: 60);
$login = new RateLimitMiddleware(
    new FileRateLimitStore($dir . '/login.json'),
    $responseFactory,
    limit: 5,
    windowSeconds: 60,
    matcher: new PathMatcher(onlyPrefixes: ['/login']),
);
```

| `keyResolver:` | Who shares a count |
| --- | --- |
| omitted, or `RateLimitMiddleware::byIp()` | Every path of one address |
| `RateLimitMiddleware::byIpAndPath()` | One address on one exact path. A client that changes the URL never reaches the limit, so use it only over a fixed set of paths |
| Your own `callable(ServerRequestInterface): string` | Whatever the string names |

Up to 0.2.2, the default was one count per address **and path**. Raise `limit` if it was sized for a single page, or pass `byIpAndPath()` to keep the earlier behavior.

### What the limiter runs before

A Milpa app runs middlewares in the order they are declared, the first one outermost. A limiter counts only the requests that reach it: when `429` has to answer before a token is checked or a signature is validated, declare it **before** the middleware that does that. Declared after, the requests that middleware refuses are never counted, and a caller can go on guessing without limit.

## Public API

| Class or Interface | Role |
| --- | --- |
| `Milpa\WebSecurity\PathMatcher` | Explicit prefix and exclusion matcher keeping unopted routes stateless |
| `Milpa\WebSecurity\CsrfMiddleware` | Synchronizer-token PSR-15 CSRF middleware (`403` fail-closed on unsafe methods) |
| `Milpa\WebSecurity\CsrfTokenStoreInterface` | Server-side CSRF token storage contract (`InMemoryCsrfTokenStore` built in) |
| `Milpa\WebSecurity\SessionCookiePolicy` | Immutable cookie spec enforcing `__Host-`, `Secure`, `HttpOnly`, and `SameSite`, with an opt-in for plain `http` on this machine |
| `Milpa\WebSecurity\SessionHardeningMiddleware` | Emits hardened `Set-Cookie` and cache/frame headers on opted-in stateful routes |
| `Milpa\WebSecurity\RateLimitMiddleware` | Injected-store PSR-15 rate limiter, by client address unless told otherwise (`429` with `Retry-After` and `X-RateLimit-*`) |
| `Milpa\WebSecurity\RateLimitStoreInterface` | Counter backend port: `hit()` answers a `RateLimitState` |
| `Milpa\WebSecurity\FileRateLimitStore` | Counter kept in a local file, shared by the requests and workers of one machine: the store for an HTTP server. One file per limiter |
| `Milpa\WebSecurity\InMemoryRateLimitStore` | Counter that lives as long as its instance: unit tests, or one process that stays alive |

## License

Apache-2.0 — see [LICENSE](LICENSE).

Milpa is designed, built, and maintained by **[Rodrigo Vicente - TeamX Agency](https://teamx.agency/?utm_source=github&utm_medium=readme&utm_campaign=milpa&utm_content=web-security)**.
