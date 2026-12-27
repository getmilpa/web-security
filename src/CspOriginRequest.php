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
 * Declarative CSP origin request submitted by an extension for commutative resolution against a
 * house's {@see ContentSecurityPolicy} ceiling.
 */
final readonly class CspOriginRequest
{
    public string $extension;

    /** @var array<string, list<string>> */
    public array $directives;

    /**
     * @param string                      $extension  non-empty extension identifier
     * @param array<string, list<string>> $directives requested sources keyed by CSP directive name
     *
     * @throws \InvalidArgumentException when the extension identifier or any directive/source is invalid
     */
    public function __construct(string $extension, array $directives)
    {
        if (preg_match('/[\x00-\x1f\x7f]/', $extension) === 1 || trim($extension) === '') {
            throw new \InvalidArgumentException('Extension identifier must be a non-empty printable string.');
        }

        $cleanExtension = trim($extension);

        $normalized = [];
        foreach ($directives as $directive => $sources) {
            $name = ContentSecurityPolicy::normalizeDirective($directive);
            $normalized[$name] = ContentSecurityPolicy::normalizeSources($name, $sources);
        }

        ksort($normalized, \SORT_STRING);
        $this->extension = $cleanExtension;
        $this->directives = $normalized;
    }
}
