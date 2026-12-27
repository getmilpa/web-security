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
 * Multi-process durable JSON file-backed {@see RateLimitStoreInterface} using exclusive file locks
 * and atomic renames so rate-limit windows survive across PHP-FPM / multi-worker processes.
 */
final readonly class FileRateLimitStore implements RateLimitStoreInterface
{
    public function __construct(private string $path)
    {
        if (trim($path) === '') {
            throw new \InvalidArgumentException('Rate limit store file path cannot be empty.');
        }
    }

    /**
     * {@inheritDoc}
     */
    public function hit(string $key, int $windowSeconds, int $now): RateLimitState
    {
        if ($windowSeconds < 1) {
            throw new \InvalidArgumentException('Rate limit windowSeconds must be >= 1.');
        }

        /** @var RateLimitState $state */
        $state = $this->mutate(static function (array $buckets) use ($key, $windowSeconds, $now): array {
            foreach ($buckets as $bucketKey => $entry) {
                if ($entry['reset_at'] <= $now) {
                    unset($buckets[$bucketKey]);
                }
            }

            $existing = $buckets[$key] ?? null;
            if ($existing === null) {
                $resetAt = $now + $windowSeconds;
                $buckets[$key] = ['count' => 1, 'reset_at' => $resetAt];

                return [$buckets, new RateLimitState(1, $resetAt)];
            }

            $count = $existing['count'] + 1;
            $resetAt = $existing['reset_at'];
            $buckets[$key] = ['count' => $count, 'reset_at' => $resetAt];

            return [$buckets, new RateLimitState($count, $resetAt)];
        });

        return $state;
    }

    /**
     * Resets the rate-limit bucket for `$key`.
     */
    public function reset(string $key): void
    {
        $this->mutate(static function (array $buckets) use ($key): array {
            unset($buckets[$key]);

            return [$buckets, null];
        });
    }

    /**
     * @param callable(array<array-key, array{count: int, reset_at: int}>): array{0: array<array-key, array{count: int, reset_at: int}>, 1: mixed} $fn
     */
    private function mutate(callable $fn): mixed
    {
        $dir = \dirname($this->path);
        if (!is_dir($dir)) {
            mkdir($dir, 0o775, true);
        }
        $lock = fopen($this->path . '.lock', 'cb');
        if ($lock === false) {
            throw new \RuntimeException(\sprintf('Cannot open lock file for "%s".', $this->path));
        }

        try {
            flock($lock, \LOCK_EX);
            $buckets = $this->readBuckets();
            [$next, $result] = $fn($buckets);
            $tmp = $this->path . '.tmp.' . bin2hex(random_bytes(4));
            // Without the cast, keys 0, 1, 2… would be written as a list instead of a map.
            $encoded = json_encode((object) $next, \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES | \JSON_THROW_ON_ERROR);
            file_put_contents($tmp, $encoded . "\n", \LOCK_EX);
            rename($tmp, $this->path);

            return $result;
        } finally {
            flock($lock, \LOCK_UN);
            fclose($lock);
        }
    }

    /**
     * PHP turns a key such as `"42"` into an integer, so a bucket is read back under either type.
     *
     * @return array<array-key, array{count: int, reset_at: int}>
     */
    private function readBuckets(): array
    {
        if (!is_file($this->path)) {
            return [];
        }
        $decoded = json_decode((string) file_get_contents($this->path), true);
        if (!\is_array($decoded)) {
            throw new \RuntimeException(\sprintf('Corrupted rate limit store JSON at "%s".', $this->path));
        }

        $buckets = [];
        foreach ($decoded as $bucketKey => $entry) {
            if (\is_array($entry)
                && \is_int($entry['count'] ?? null) && \is_int($entry['reset_at'] ?? null)) {
                $buckets[$bucketKey] = [
                    'count' => $entry['count'],
                    'reset_at' => $entry['reset_at'],
                ];
            }
        }

        return $buckets;
    }
}
