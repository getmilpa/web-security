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
 * Explicit route path selector so security middlewares apply strictly to opted-in surfaces
 * while stateless routes (such as `/ping`) stay untouched with zero cookies or state.
 *
 * The slashes at the ends of a path do not make another path, as in a router: `/account` and `/account/` are one entry.
 * Entries are literal text, with no `{parameters}`.
 */
final readonly class PathMatcher
{
    /**
     * @param list<string> $onlyPrefixes when non-empty, only these paths and the ones below them match; the root holds every path
     * @param list<string> $excludePaths paths bypassed with the ones below them even when matching `$onlyPrefixes`; the root
     *                                   excludes itself alone, and an empty entry or one with no first slash excludes nothing
     */
    public function __construct(
        public array $onlyPrefixes = [],
        public array $excludePaths = [],
    ) {
    }

    /**
     * True when `$path` is covered by this matcher.
     */
    public function matches(string $path): bool
    {
        foreach ($this->excludePaths as $entry) {
            $excluded = rtrim($entry, '/');
            if ($excluded === '' ? $entry !== '' && $path === '/' : str_starts_with($path . '/', $excluded . '/')) {
                return false;
            }
        }

        if ($this->onlyPrefixes === []) {
            return true;
        }

        $asked = trim($path, '/') . '/';
        foreach ($this->onlyPrefixes as $entry) {
            $prefix = trim($entry, '/');
            if ($prefix === '' || str_starts_with($asked, $prefix . '/')) {
                return true;
            }
        }

        return false;
    }
}
