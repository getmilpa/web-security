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
 * Server-side token store backing {@see CsrfMiddleware}.
 */
interface CsrfTokenStoreInterface
{
    /**
     * Returns the active CSRF token for `$sessionId`, or `null` when none has been issued.
     */
    public function get(string $sessionId): ?string;

    /**
     * Stores an explicit CSRF token for `$sessionId`.
     */
    public function set(string $sessionId, string $token): void;

    /**
     * Generates, stores, and returns a fresh cryptographically random token for `$sessionId`.
     */
    public function rotate(string $sessionId): string;
}
