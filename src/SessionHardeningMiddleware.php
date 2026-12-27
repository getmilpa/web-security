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
 * Opt-in PSR-15 session hardening middleware that emits hardened `Set-Cookie` and cache/frame security headers
 * strictly on opted-in stateful routes carrying an active session id — never emitting cookies on stateless routes.
 */
final readonly class SessionHardeningMiddleware implements MiddlewareInterface
{
    public function __construct(
        private SessionCookiePolicy $policy = new SessionCookiePolicy(),
        private ?PathMatcher $matcher = null,
        private string $sessionIdAttribute = 'milpa.session_id',
        private bool $enabled = true,
    ) {
    }

    /**
     * Attaches hardened session cookie and response headers only when enabled, matched, and stateful.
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

        $sessionId = $request->getAttribute($this->sessionIdAttribute);
        if (!\is_string($sessionId) || trim($sessionId) === '') {
            return $response;
        }

        return $response
            ->withAddedHeader('Set-Cookie', $this->policy->formatSetCookieForRequest(trim($sessionId), $request))
            ->withHeader('Cache-Control', 'no-store, private')
            ->withHeader('Vary', 'Cookie')
            ->withHeader('X-Content-Type-Options', 'nosniff')
            ->withHeader('X-Frame-Options', 'DENY');
    }
}
