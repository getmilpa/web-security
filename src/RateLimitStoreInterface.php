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
 * Injected counter store port backing {@see RateLimitMiddleware}.
 */
interface RateLimitStoreInterface
{
    /**
     * Increments the counter for `$key` inside its current fixed window at `$now` and returns updated state.
     */
    public function hit(string $key, int $windowSeconds, int $now): RateLimitState;
}
