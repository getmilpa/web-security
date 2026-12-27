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
 * Multi-process durable JSON file-backed {@see CsrfTokenStoreInterface} using exclusive file locks
 * and atomic renames, with optional TTL expiration and atomic single-use consumption.
 */
final readonly class FileCsrfTokenStore implements CsrfTokenStoreInterface
{
    /** @var (\Closure(): int)|null */
    private ?\Closure $clock;

    /**
     * @param (callable(): int)|null $clock optional deterministic UTC epoch clock
     */
    public function __construct(
        private string $path,
        private ?int $ttlSeconds = null,
        ?callable $clock = null,
    ) {
        if (trim($path) === '') {
            throw new \InvalidArgumentException('CSRF store file path cannot be empty.');
        }
        if ($ttlSeconds !== null && $ttlSeconds < 1) {
            throw new \InvalidArgumentException('CSRF token TTL must be >= 1 second when set.');
        }
        $this->clock = $clock === null ? null : \Closure::fromCallable($clock);
    }

    /**
     * {@inheritDoc}
     */
    public function get(string $sessionId): ?string
    {
        $now = $this->now();
        $records = $this->readRecords();
        $entry = $records[$sessionId] ?? null;
        if ($entry === null) {
            return null;
        }
        if ($entry['expires_at'] !== null && $entry['expires_at'] <= $now) {
            return null;
        }

        return $entry['token'];
    }

    /**
     * {@inheritDoc}
     */
    public function set(string $sessionId, string $token): void
    {
        if (trim($sessionId) === '' || trim($token) === '') {
            throw new \InvalidArgumentException('CSRF sessionId and token cannot be empty.');
        }

        $now = $this->now();
        $expiresAt = $this->ttlSeconds !== null ? $now + $this->ttlSeconds : null;

        $this->mutate(static function (array $records) use ($sessionId, $token, $expiresAt, $now): array {
            $records = self::pruneExpired($records, $now);
            $records[$sessionId] = [
                'token' => $token,
                'expires_at' => $expiresAt,
            ];

            return [$records, null];
        });
    }

    /**
     * {@inheritDoc}
     */
    public function rotate(string $sessionId): string
    {
        $token = bin2hex(random_bytes(32));
        $this->set($sessionId, $token);

        return $token;
    }

    /**
     * Atomically verifies and consumes a single-use CSRF token for `$sessionId`.
     *
     * Returns `true` strictly once when `$token` matches the non-expired stored value in constant time;
     * concurrent or subsequent calls with the same token return `false`.
     */
    public function consume(string $sessionId, string $token): bool
    {
        $now = $this->now();

        /** @var bool $consumed */
        $consumed = $this->mutate(static function (array $records) use ($sessionId, $token, $now): array {
            $records = self::pruneExpired($records, $now);
            $entry = $records[$sessionId] ?? null;
            if ($entry === null || !hash_equals($entry['token'], $token)) {
                return [$records, false];
            }
            unset($records[$sessionId]);

            return [$records, true];
        });

        return $consumed;
    }

    /**
     * Deletes any stored CSRF token for `$sessionId`.
     */
    public function forget(string $sessionId): void
    {
        $now = $this->now();

        $this->mutate(static function (array $records) use ($sessionId, $now): array {
            $records = self::pruneExpired($records, $now);
            unset($records[$sessionId]);

            return [$records, null];
        });
    }

    private function now(): int
    {
        return $this->clock !== null ? ($this->clock)() : time();
    }

    /**
     * @param callable(array<array-key, array{token: string, expires_at: ?int}>): array{0: array<array-key, array{token: string, expires_at: ?int}>, 1: mixed} $fn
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
            $records = $this->readRecords();
            [$next, $result] = $fn($records);
            $tmp = $this->path . '.tmp.' . bin2hex(random_bytes(4));
            // Without the cast, sessions 0, 1, 2… would be written as a list instead of a map.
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
     * PHP turns a session id such as `"42"` into an integer key, so a record is read back under either type.
     *
     * @return array<array-key, array{token: string, expires_at: ?int}>
     */
    private function readRecords(): array
    {
        if (!is_file($this->path)) {
            return [];
        }
        $decoded = json_decode((string) file_get_contents($this->path), true);
        if (!\is_array($decoded)) {
            throw new \RuntimeException(\sprintf('Corrupted CSRF token store JSON at "%s".', $this->path));
        }

        $records = [];
        foreach ($decoded as $sid => $entry) {
            if (\is_array($entry) && \is_string($entry['token'] ?? null)) {
                $exp = $entry['expires_at'] ?? null;
                $records[$sid] = [
                    'token' => $entry['token'],
                    'expires_at' => \is_int($exp) ? $exp : null,
                ];
            }
        }

        return $records;
    }

    /**
     * @param array<array-key, array{token: string, expires_at: ?int}> $records
     *
     * @return array<array-key, array{token: string, expires_at: ?int}>
     */
    private static function pruneExpired(array $records, int $now): array
    {
        foreach ($records as $sid => $entry) {
            if ($entry['expires_at'] !== null && $entry['expires_at'] <= $now) {
                unset($records[$sid]);
            }
        }

        return $records;
    }
}
