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
 * Deterministic in-memory fixed-window {@see RateLimitStoreInterface} suitable for tests and single-worker limits.
 */
final class InMemoryRateLimitStore implements RateLimitStoreInterface
{
    /** @var array<string, array{count: int, reset_at: int}> */
    private array $buckets = [];

    private int $totalHits = 0;

    /**
     * {@inheritDoc}
     */
    public function hit(string $key, int $windowSeconds, int $now): RateLimitState
    {
        ++$this->totalHits;
        $bucket = $this->buckets[$key] ?? null;
        if ($bucket === null || $now >= $bucket['reset_at']) {
            $bucket = ['count' => 1, 'reset_at' => $now + $windowSeconds];
        } else {
            $bucket = ['count' => $bucket['count'] + 1, 'reset_at' => $bucket['reset_at']];
        }
        $this->buckets[$key] = $bucket;

        return new RateLimitState($bucket['count'], $bucket['reset_at']);
    }

    /**
     * Total number of `hit()` calls recorded across all keys (useful for zero-touch assertions on unopted routes).
     */
    public function totalHits(): int
    {
        return $this->totalHits;
    }
}
