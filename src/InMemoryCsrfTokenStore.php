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
 * In-memory {@see CsrfTokenStoreInterface} using 256-bit cryptographically random tokens.
 */
final class InMemoryCsrfTokenStore implements CsrfTokenStoreInterface
{
    /** @var array<string, string> */
    private array $tokens = [];

    /**
     * {@inheritDoc}
     */
    public function get(string $sessionId): ?string
    {
        return $this->tokens[$sessionId] ?? null;
    }

    /**
     * {@inheritDoc}
     */
    public function set(string $sessionId, string $token): void
    {
        $this->tokens[$sessionId] = $token;
    }

    /**
     * {@inheritDoc}
     */
    public function rotate(string $sessionId): string
    {
        $token = bin2hex(random_bytes(32));
        $this->tokens[$sessionId] = $token;

        return $token;
    }
}
