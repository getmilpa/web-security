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
 * Opt-in PSR-15 opaque session-ID bootstrap middleware scoped via {@see PathMatcher}.
 *
 * Reads a validated hexadecimal session ID from the cookie named by {@see SessionCookiePolicy}
 * (or mints a fresh 128-bit ID on safe methods when `$mintOnSafeMethods` is enabled) and attaches
 * it to `$sessionIdAttribute` (`milpa.session_id`) so downstream {@see SessionHardeningMiddleware}
 * and {@see CsrfMiddleware} compose without custom boilerplate while keeping unopted routes 100% stateless.
 */
final readonly class OpaqueSessionMiddleware implements MiddlewareInterface
{
    /** @var list<string> */
    private const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS'];

    public function __construct(
        private SessionCookiePolicy $policy = new SessionCookiePolicy(),
        private ?PathMatcher $matcher = null,
        private string $sessionIdAttribute = 'milpa.session_id',
        private bool $mintOnSafeMethods = true,
        private bool $enabled = true,
    ) {
    }

    /**
     * Resolves or mints an opaque session ID strictly on matched routes and attaches it as a request attribute.
     */
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (!$this->enabled) {
            return $handler->handle($request);
        }

        if ($this->matcher !== null && !$this->matcher->matches($request->getUri()->getPath())) {
            return $handler->handle($request);
        }

        $cookies = $request->getCookieParams();
        $raw = $cookies[$this->policy->cookieName] ?? null;
        $sessionId = \is_string($raw) && preg_match('/^[a-f0-9]{32,128}$/', $raw) === 1
            ? $raw
            : null;

        if ($sessionId === null && $this->mintOnSafeMethods && \in_array(strtoupper($request->getMethod()), self::SAFE_METHODS, true)) {
            $sessionId = bin2hex(random_bytes(16));
        }

        if ($sessionId !== null) {
            $request = $request->withAttribute($this->sessionIdAttribute, $sessionId);
        }

        return $handler->handle($request);
    }
}
