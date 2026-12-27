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

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Composable PSR-15 middleware that attaches deterministic strict-CSP and browser security headers
 * without ever starting a session, emitting `Set-Cookie`, mutating cache headers, or injecting
 * per-request nonces.
 */
final readonly class SecurityHeadersMiddleware implements MiddlewareInterface
{
    /**
     * @throws \InvalidArgumentException when any header value contains control/CRLF characters or HSTS max-age is negative
     */
    public function __construct(
        private ContentSecurityPolicy $csp = new ContentSecurityPolicy(),
        private bool $reportOnly = false,
        private string $referrerPolicy = 'strict-origin-when-cross-origin',
        private ?string $frameOptions = 'DENY',
        private string $permissionsPolicy = 'camera=(), microphone=(), geolocation=()',
        private ?int $hstsMaxAge = 31536000,
        private bool $hstsIncludeSubDomains = true,
        private bool $hstsPreload = false,
        private bool $forceHsts = false,
        private ?PathMatcher $matcher = null,
        private bool $enabled = true,
    ) {
        self::assertSafeHeaderValue('Referrer-Policy', $referrerPolicy);
        if ($frameOptions !== null) {
            self::assertSafeHeaderValue('X-Frame-Options', $frameOptions);
        }
        self::assertSafeHeaderValue('Permissions-Policy', $permissionsPolicy);
        if ($hstsMaxAge !== null && $hstsMaxAge < 0) {
            throw new \InvalidArgumentException('HSTS max-age cannot be negative.');
        }
    }

    /**
     * Attaches security headers to matched responses while preserving cache headers and statelessness.
     */
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $response = $handler->handle($request);
        if (!$this->enabled) {
            return $response;
        }

        if ($this->matcher !== null && !$this->matcher->matches($request->getUri()->getPath())) {
            return $response;
        }

        $cspHeader = $this->reportOnly ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy';
        $response = $response
            ->withHeader($cspHeader, $this->csp->toHeaderValue())
            ->withHeader('X-Content-Type-Options', 'nosniff');

        if ($this->referrerPolicy !== '') {
            $response = $response->withHeader('Referrer-Policy', $this->referrerPolicy);
        }

        if ($this->frameOptions !== null && $this->frameOptions !== '') {
            $response = $response->withHeader('X-Frame-Options', $this->frameOptions);
        }

        if ($this->permissionsPolicy !== '') {
            $response = $response->withHeader('Permissions-Policy', $this->permissionsPolicy);
        }

        if ($this->hstsMaxAge !== null && ($this->forceHsts || strtolower($request->getUri()->getScheme()) === 'https')) {
            $hsts = 'max-age=' . $this->hstsMaxAge;
            if ($this->hstsIncludeSubDomains) {
                $hsts .= '; includeSubDomains';
            }
            if ($this->hstsPreload) {
                $hsts .= '; preload';
            }
            $response = $response->withHeader('Strict-Transport-Security', $hsts);
        }

        return $response;
    }

    /**
     * Rejects header values containing CR, LF, or NUL bytes to prevent response splitting.
     */
    private static function assertSafeHeaderValue(string $header, string $value): void
    {
        if (preg_match('/[\r\n\x00]/', $value) === 1) {
            throw new \InvalidArgumentException(\sprintf('Header "%s" value cannot contain CR, LF, or NUL bytes.', $header));
        }
    }
}
