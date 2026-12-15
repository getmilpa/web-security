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
 */
final readonly class PathMatcher
{
    /**
     * @param list<string> $onlyPrefixes when non-empty, only paths starting with one of these prefixes match
     * @param list<string> $excludePaths exact paths or prefixes explicitly bypassed even when matching `$onlyPrefixes`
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
        foreach ($this->excludePaths as $excluded) {
            if ($path === $excluded || ($excluded !== '/' && str_starts_with($path, rtrim($excluded, '/') . '/'))) {
                return false;
            }
        }

        if ($this->onlyPrefixes === []) {
            return true;
        }

        foreach ($this->onlyPrefixes as $prefix) {
            if ($prefix === '/' || $path === $prefix || str_starts_with($path, rtrim($prefix, '/') . '/')) {
                return true;
            }
        }

        return false;
    }
}
