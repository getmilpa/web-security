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
 * Immutable counter snapshot returned by {@see RateLimitStoreInterface::hit()}.
 */
final readonly class RateLimitState
{
    public function __construct(
        public int $count,
        public int $resetAt,
    ) {
    }
}
