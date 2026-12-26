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
 * An entry is the path a route declares, read as milpa/http's router reads it. The slashes at the ends do not make another
 * path: `/account` and `/account/` are one entry. A whole segment written `{name}` stands for any one segment, so
 * `/units/{unit}/book` covers `/units/7/book` and leaves `/units` and `/units/health` alone; every other segment is
 * literal text.
 *
 * What a router serves with an empty segment, a prefix covers and an exclusion leaves covered.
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
        $asked = explode('/', trim($path, '/'));
        foreach ($this->excludePaths as $entry) {
            $excluded = trim($entry, '/');
            if (str_starts_with($entry, '/') && ($excluded === '' ? $asked === [''] : self::covers($excluded, $asked, false))) {
                return false;
            }
        }

        if ($this->onlyPrefixes === []) {
            return true;
        }

        foreach ($this->onlyPrefixes as $entry) {
            $prefix = trim($entry, '/');
            if ($prefix === '' || self::covers($prefix, $asked, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a path begins with the segments of an entry.
     *
     * @param list<string> $asked
     */
    private static function covers(string $entry, array $asked, bool $orEmpty): bool
    {
        foreach (explode('/', $entry) as $at => $segment) {
            $given = $asked[$at] ?? null;
            $any = ($orEmpty || $given !== '') && preg_match('/^\{\w+\}$/', $segment) === 1;
            if ($given === null || ($given !== $segment && !$any)) {
                return false;
            }
        }

        return true;
    }
}
