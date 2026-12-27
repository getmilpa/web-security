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
 * Audit record emitted when an extension's {@see CspOriginRequest} asks for an origin outside the
 * house's ceiling or a forbidden unsafe token.
 */
final readonly class DeniedCspOrigin
{
    public function __construct(
        public string $extension,
        public string $directive,
        public string $source,
        public string $reason,
    ) {
    }
}
