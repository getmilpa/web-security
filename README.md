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
use Milpa\WebSecurity\InMemoryCsrfTokenStore;
use Milpa\WebSecurity\InMemoryRateLimitStore;
use Milpa\WebSecurity\PathMatcher;
use Milpa\WebSecurity\RateLimitMiddleware;
use Milpa\WebSecurity\SessionCookiePolicy;
use Milpa\WebSecurity\SessionHardeningMiddleware;

$webRoutes = new PathMatcher(onlyPrefixes: ['/<web-prefix>'], excludePaths: ['/<stateless-path>']);

$csrf = new CsrfMiddleware(new InMemoryCsrfTokenStore(), $responseFactory, matcher: $webRoutes);
$session = new SessionHardeningMiddleware(new SessionCookiePolicy(), matcher: $webRoutes);
$rateLimit = new RateLimitMiddleware(new InMemoryRateLimitStore(), $responseFactory, limit: 60, windowSeconds: 60, matcher: $webRoutes);
```

Stateless endpoints outside `$webRoutes` pass through with **`0` `Set-Cookie` headers**, **`0` CSRF tokens**, and **`0` rate-limit store writes**.

An entry is the path a route declares, and covers everything below it: `/account` covers `/account/settings` and not `/accounts`. A slash at either end makes no difference, and a whole segment written `{name}` stands for any one segment: `/units/{unit}/book` covers `/units/7/book` and leaves `/units` and `/units/health` alone. An exclusion begins with a slash; `/` excludes the root alone.

## Public API

| Class or Interface | Role |
| --- | --- |
| `Milpa\WebSecurity\PathMatcher` | Explicit prefix and exclusion matcher keeping unopted routes stateless |
| `Milpa\WebSecurity\CsrfMiddleware` | Synchronizer-token PSR-15 CSRF middleware (`403` fail-closed on unsafe methods) |
| `Milpa\WebSecurity\CsrfTokenStoreInterface` | Server-side CSRF token storage contract (`InMemoryCsrfTokenStore` built in) |
| `Milpa\WebSecurity\SessionCookiePolicy` | Immutable cookie spec enforcing `__Host-`, `Secure`, `HttpOnly`, and `SameSite` |
| `Milpa\WebSecurity\SessionHardeningMiddleware` | Emits hardened `Set-Cookie` and cache/frame headers on opted-in stateful routes |
| `Milpa\WebSecurity\RateLimitMiddleware` | Injected-store PSR-15 rate limiter (`429` with `Retry-After` and `X-RateLimit-*`) |
| `Milpa\WebSecurity\RateLimitStoreInterface` | Counter backend port (`InMemoryRateLimitStore` and `RateLimitState` built in) |

## License

Apache-2.0 — see [LICENSE](LICENSE).

Milpa is designed, built, and maintained by **[Rodrigo Vicente - TeamX Agency](https://teamx.agency/?utm_source=github&utm_medium=readme&utm_campaign=milpa&utm_content=web-security)**.
