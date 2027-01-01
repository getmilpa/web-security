# Changelog

## [0.4.3](https://github.com/getmilpa/web-security/compare/v0.4.2...v0.4.3) (2027-01-01)


### Documentation

* **web-security:** show how to attach HTTP middleware ([#25](https://github.com/getmilpa/web-security/pull/25)) ([69be89e](https://github.com/getmilpa/web-security/commit/69be89e40c6af63cf7757a03b8ae2fcb258586fb))

## [0.4.2](https://github.com/getmilpa/web-security/compare/v0.4.1...v0.4.2) (2026-12-31)


### Documentation

* **rate-limit:** document `FileRateLimitStore` for cross-request HTTP servers ([#23](https://github.com/getmilpa/web-security/pull/23)) ([7508e25](https://github.com/getmilpa/web-security/commit/7508e25676f360ecb70bbc3b6dbbfaca37b808a7))

## [0.4.1](https://github.com/getmilpa/web-security/compare/v0.4.0...v0.4.1) (2026-12-27)


### Bug Fixes

* **session:** let a form served over http on loopback keep its session ([#20](https://github.com/getmilpa/web-security/issues/20)) ([3f5c70a](https://github.com/getmilpa/web-security/commit/3f5c70afd9b1bab9618995c241de77eea749ce10))

## [0.4.0](https://github.com/getmilpa/web-security/compare/v0.3.0...v0.4.0) (2026-12-27)


### Features

* **headers:** add SecurityHeadersMiddleware and commutative strict CSP composition ([#18](https://github.com/getmilpa/web-security/issues/18)) ([e554d11](https://github.com/getmilpa/web-security/commit/e554d11214a0a8fb767875c824f73b2960a24c17))

## [0.3.0](https://github.com/getmilpa/web-security/compare/v0.2.2...v0.3.0) (2026-12-27)


### Features

* **rate-limit:** count by client IP by default and preserve numeric keys in file stores ([#15](https://github.com/getmilpa/web-security/issues/15)) ([3252964](https://github.com/getmilpa/web-security/commit/32529641b2049f82d9c14b77c43ac933f3ef0afd))

## [0.2.2](https://github.com/getmilpa/web-security/compare/v0.2.1...v0.2.2) (2026-12-26)


### Bug Fixes

* **matcher:** normalize edge slashes and match route placeholders in PathMatcher ([#13](https://github.com/getmilpa/web-security/issues/13)) ([a88a02a](https://github.com/getmilpa/web-security/commit/a88a02a99154948a6be32741bff687660c0483da))

## [0.2.1](https://github.com/getmilpa/web-security/compare/v0.2.0...v0.2.1) (2026-12-19)

### Bug Fixes

* Run the release guard directly when Release Please creates a release and exclude the publishing run from the wait.
* Reject incomplete checks or active workflows when the release guard times out.

## [0.2.0](https://github.com/getmilpa/web-security/compare/v0.1.2...v0.2.0) (2026-12-17)

### Features

* Add durable `FileCsrfTokenStore` and `FileRateLimitStore` implementations and opt-in `OpaqueSessionMiddleware` for selected paths. ([#5](https://github.com/getmilpa/web-security/pull/5))

## [0.1.2](https://github.com/getmilpa/web-security/compare/v0.1.1...v0.1.2) (2026-12-16)


### Bug Fixes

* **manifest:** disambiguate capability briefing against overlapping family packages ([#3](https://github.com/getmilpa/web-security/issues/3)) ([fa12445](https://github.com/getmilpa/web-security/commit/fa124451708151ae661332044275a2e2be9e3e97))

## [0.1.1](https://github.com/getmilpa/web-security/compare/v0.1.0...v0.1.1) (2026-12-15)


### Bug Fixes

* cite greenhouse decisions/0649 graduation contract ([0d0e4ab](https://github.com/getmilpa/web-security/commit/0d0e4abb22788807d50bf8f69013346c57dd826f))

## 0.1.0 (2026-12-15)


### Features

* initial implementation of milpa/web-security (7d) ([458f5e3](https://github.com/getmilpa/web-security/commit/458f5e3627e72fd972af70bb477f9601854f0f73))
