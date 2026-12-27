<?php

/**
 * This file is part of milpa/web-security — composable PSR-15 web security middlewares for Milpa apps.
 *
 * (c) Rodrigo Vicente - TeamX Agency — https://teamx.agency <hola@teamx.agency>
 *
 * @license Apache-2.0
 *
 * @link    https://github.com/getmilpa/web-security
 */

declare(strict_types=1);

namespace Milpa\WebSecurity;

/**
 * Immutable, deterministic Content-Security-Policy value object with strict-by-default directives,
 * zero dynamic nonces, and commutative house-ceiling composition for extension origin requests.
 */
final readonly class ContentSecurityPolicy
{
    /** @var array<string, list<string>> */
    public const array STRICT_DEFAULTS = [
        'base-uri' => ["'self'"],
        'connect-src' => ["'self'"],
        'default-src' => ["'self'"],
        'font-src' => ["'self'"],
        'form-action' => ["'self'"],
        'frame-ancestors' => ["'none'"],
        'img-src' => ["'self'"],
        'object-src' => ["'none'"],
        'script-src' => ["'self'"],
        'style-src' => ["'self'"],
    ];

    /** @var list<string> */
    private const array EXTENSION_FORBIDDEN_TOKENS = [
        "'unsafe-inline'",
        "'unsafe-eval'",
        "'unsafe-hashes'",
        '*',
    ];

    /** @var array<string, list<string>> */
    private array $directives;

    /**
     * @param array<string, list<string>> $directives map of CSP directive names to non-empty source lists
     *
     * @throws \InvalidArgumentException when a directive name or source token is empty or malformed
     */
    public function __construct(array $directives = self::STRICT_DEFAULTS)
    {
        if ($directives === []) {
            throw new \InvalidArgumentException('A Content-Security-Policy must declare at least one directive.');
        }

        $normalized = [];
        foreach ($directives as $directive => $sources) {
            $name = self::normalizeDirective($directive);
            $normalized[$name] = self::normalizeSources($name, $sources);
        }

        ksort($normalized, \SORT_STRING);
        $this->directives = $normalized;
    }

    /**
     * Returns the strict baseline policy: `'self'` for active/static resources, `'none'` for
     * `object-src` and `frame-ancestors`, zero `'unsafe-inline'`, zero `'unsafe-eval'`, zero nonces.
     */
    public static function strict(): self
    {
        return new self(self::STRICT_DEFAULTS);
    }

    /**
     * Returns a copy with `$directive` replaced by `$sources`.
     *
     * @param list<string> $sources
     */
    public function withDirective(string $directive, array $sources): self
    {
        $directives = $this->directives;
        $directives[self::normalizeDirective($directive)] = self::normalizeSources($directive, $sources);

        return new self($directives);
    }

    /**
     * Returns a copy adding `$sources` to `$directive`, replacing `'none'` when concrete sources are added.
     */
    public function withAddedSources(string $directive, string ...$sources): self
    {
        $name = self::normalizeDirective($directive);
        $incoming = self::normalizeSources($name, array_values($sources));
        $current = $this->directives[$name] ?? [];

        if (\in_array("'none'", $incoming, true)) {
            $merged = ["'none'"];
        } else {
            $base = array_values(array_filter(
                $current,
                static fn (string $token): bool => $token !== "'none'",
            ));
            $merged = array_values(array_unique([...$base, ...$incoming]));
        }

        $directives = $this->directives;
        $directives[$name] = $merged;

        return new self($directives);
    }

    /**
     * Composes extension origin requests against `$houseBaseline` without ever widening past
     * `$houseCeiling`. Output policy and denial list are strictly commutative and order-independent.
     */
    public static function compose(
        self $houseBaseline,
        self $houseCeiling,
        CspOriginRequest ...$requests,
    ): CspCompositionResult {
        $effective = $houseBaseline->directives;
        $denied = [];

        foreach ($requests as $request) {
            foreach ($request->directives as $directive => $sources) {
                $allowedInCeiling = $houseCeiling->sources($directive);

                foreach ($sources as $source) {
                    if (self::isForbiddenForExtension($source)) {
                        $denied[] = new DeniedCspOrigin(
                            $request->extension,
                            $directive,
                            $source,
                            'unsafe_token_forbidden',
                        );
                        continue;
                    }

                    if (!\in_array($source, $allowedInCeiling, true)) {
                        $denied[] = new DeniedCspOrigin(
                            $request->extension,
                            $directive,
                            $source,
                            'outside_house_ceiling',
                        );
                        continue;
                    }

                    $existing = $effective[$directive] ?? [];
                    if ($source === "'none'") {
                        $effective[$directive] = ["'none'"];
                        continue;
                    }

                    $filtered = array_values(array_filter(
                        $existing,
                        static fn (string $token): bool => $token !== "'none'",
                    ));
                    $filtered[] = $source;
                    $effective[$directive] = array_values(array_unique($filtered));
                }
            }
        }

        usort(
            $denied,
            static fn (DeniedCspOrigin $a, DeniedCspOrigin $b): int => [$a->extension, $a->directive, $a->source, $a->reason]
                <=> [$b->extension, $b->directive, $b->source, $b->reason],
        );

        return new CspCompositionResult(new self($effective), $denied);
    }

    /**
     * Like {@see self::compose()}, but throws a `\DomainException` if any extension requested an
     * origin outside `$houseCeiling` or any forbidden unsafe token.
     *
     * @throws \DomainException when one or more requested origins are denied
     */
    public static function composeStrict(
        self $houseBaseline,
        self $houseCeiling,
        CspOriginRequest ...$requests,
    ): self {
        $result = self::compose($houseBaseline, $houseCeiling, ...$requests);
        if (!$result->isClean()) {
            $summary = array_map(
                static fn (DeniedCspOrigin $d): string => \sprintf('%s:%s=%s (%s)', $d->extension, $d->directive, $d->source, $d->reason),
                $result->denied,
            );

            throw new \DomainException('CSP extension origin request denied: ' . implode(', ', $summary));
        }

        return $result->policy;
    }

    /**
     * Returns the canonically sorted directive map.
     *
     * @return array<string, list<string>>
     */
    public function directives(): array
    {
        return $this->directives;
    }

    /**
     * Returns the sorted sources for `$directive`, or `[]` when absent.
     *
     * @return list<string>
     */
    public function sources(string $directive): array
    {
        return $this->directives[self::normalizeDirective($directive)] ?? [];
    }

    /**
     * Returns true when any directive contains `'unsafe-inline'`, `'unsafe-eval'`, or `*`.
     */
    public function allowsUnsafe(): bool
    {
        foreach ($this->directives as $sources) {
            foreach ($sources as $source) {
                $lower = strtolower($source);
                if ($lower === "'unsafe-inline'" || $lower === "'unsafe-eval'" || $lower === '*') {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Returns true when any directive contains a per-request `'nonce-...'` token, which breaks
     * deterministic public page caching.
     */
    public function hasDynamicNonce(): bool
    {
        foreach ($this->directives as $sources) {
            foreach ($sources as $source) {
                if (str_starts_with(strtolower($source), "'nonce-")) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Serializes the policy as a deterministic `Content-Security-Policy` header value.
     */
    public function toHeaderValue(): string
    {
        $parts = [];
        foreach ($this->directives as $directive => $sources) {
            $parts[] = $directive . ' ' . implode(' ', $sources);
        }

        return implode('; ', $parts);
    }

    /**
     * Validates and normalizes a CSP directive name.
     *
     * @internal
     */
    public static function normalizeDirective(string $directive): string
    {
        if (preg_match('/[\x00-\x1f\x7f]/', $directive) === 1) {
            throw new \InvalidArgumentException('Invalid CSP directive name: ' . $directive);
        }

        $name = strtolower(trim($directive));
        if (preg_match('/^[a-z][a-z0-9-]*$/', $name) !== 1) {
            throw new \InvalidArgumentException('Invalid CSP directive name: ' . $directive);
        }

        return $name;
    }

    /**
     * Validates, deduplicates, and canonically sorts source tokens for one directive.
     *
     * @param list<string> $sources
     *
     * @return list<string>
     *
     * @internal
     */
    public static function normalizeSources(string $directive, array $sources): array
    {
        if ($sources === []) {
            throw new \InvalidArgumentException(\sprintf('CSP directive "%s" must have at least one source token.', $directive));
        }

        $clean = [];
        foreach ($sources as $source) {
            if (preg_match('/[\x00-\x1f\x7f]/', $source) === 1) {
                throw new \InvalidArgumentException(\sprintf('Invalid CSP source token for "%s": %s', $directive, $source));
            }
            $token = trim($source);
            if ($token === '' || preg_match('/[\s;,]/', $token) === 1) {
                throw new \InvalidArgumentException(\sprintf('Invalid CSP source token for "%s": %s', $directive, $source));
            }
            $clean[] = $token;
        }

        $unique = array_values(array_unique($clean));
        if (\count($unique) > 1 && \in_array("'none'", $unique, true)) {
            throw new \InvalidArgumentException(\sprintf("CSP directive \"%s\" cannot combine 'none' with other sources.", $directive));
        }

        sort($unique, \SORT_STRING);

        return $unique;
    }

    /**
     * True when `$source` is never grantable to an extension regardless of house ceiling.
     */
    private static function isForbiddenForExtension(string $source): bool
    {
        $lower = strtolower($source);
        if (\in_array($lower, self::EXTENSION_FORBIDDEN_TOKENS, true)) {
            return true;
        }

        return str_starts_with($lower, "'nonce-");
    }
}
