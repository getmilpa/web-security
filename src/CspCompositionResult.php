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
 * Result of composing extension {@see CspOriginRequest} entries against a house baseline and ceiling.
 */
final readonly class CspCompositionResult
{
    /**
     * @param list<DeniedCspOrigin> $denied canonically sorted origins refused by the ceiling or safety floor
     */
    public function __construct(
        public ContentSecurityPolicy $policy,
        public array $denied = [],
    ) {
    }

    /**
     * True when every requested extension origin stayed within the house ceiling and safety floor.
     */
    public function isClean(): bool
    {
        return $this->denied === [];
    }
}
