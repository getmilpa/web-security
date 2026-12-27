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

use Psr\Http\Message\ServerRequestInterface;

/**
 * Immutable hardened session cookie specification validating RFC cookie prefix and SameSite invariants fail-closed.
 */
final readonly class SessionCookiePolicy
{
    /** The hosts that name this machine: the ones a browser trusts over plain http. */
    private const array LOOPBACK = ['localhost', '127.0.0.1', '::1', '[::1]'];

    /**
     * @param 'Strict'|'Lax'|'None' $sameSite
     * @param bool                  $allowInsecureLoopback lets {@see self::formatSetCookieForRequest()} leave `Secure` out for a
     *                                                     request that came to this machine over plain http
     */
    public function __construct(
        public string $cookieName = '__Host-milpa_session',
        public bool $httpOnly = true,
        public bool $secure = true,
        public string $sameSite = 'Lax',
        public string $path = '/',
        public ?int $maxAge = null,
        public bool $allowInsecureLoopback = false,
    ) {
        if (trim($cookieName) === '' || preg_match('/[;\r\n\s=]/', $cookieName) === 1) {
            throw new \InvalidArgumentException('Cookie name must be a valid non-empty HTTP cookie token.');
        }
        if (str_starts_with($cookieName, '__Host-') && (!$secure || $path !== '/')) {
            throw new \InvalidArgumentException('__Host- cookies require Secure=true and Path="/".');
        }
        if ($sameSite === 'None' && !$secure) {
            throw new \InvalidArgumentException('SameSite=None cookies require Secure=true.');
        }
        if ($allowInsecureLoopback) {
            $needsSecure = match (true) {
                str_starts_with($cookieName, '__Host-') => '__Host- cookies',
                str_starts_with($cookieName, '__Secure-') => '__Secure- cookies',
                $sameSite === 'None' => 'SameSite=None cookies',
                default => null,
            };
            if ($needsSecure !== null) {
                throw new \InvalidArgumentException($needsSecure . ' require Secure=true everywhere, so they cannot allow an insecure loopback.');
            }
        }
        if ($maxAge !== null && $maxAge < 0) {
            throw new \InvalidArgumentException('maxAge must be >= 0 when set.');
        }
    }

    /**
     * Formats a RFC 6265 `Set-Cookie` header value using this policy.
     */
    public function formatSetCookie(string $value): string
    {
        return $this->format($value, $this->secure);
    }

    /**
     * Formats the `Set-Cookie` value for the origin `$request` came to.
     *
     * Several clients drop a `Secure` cookie that arrives over plain http, even from this machine, and a form served there
     * loses its session. A policy with `$allowInsecureLoopback` leaves `Secure` out for `http://` on `localhost`, `127.0.0.1`
     * or `::1`, and nowhere else. The host is the one the request names: a proxy that serves https to the world has to pass on
     * the host it was asked for, or its requests read as local ones.
     */
    public function formatSetCookieForRequest(string $value, ServerRequestInterface $request): string
    {
        $uri = $request->getUri();
        $exempt = $this->allowInsecureLoopback
            && strtolower($uri->getScheme()) === 'http'
            && \in_array(strtolower($uri->getHost()), self::LOOPBACK, true);

        return $this->format($value, $this->secure && !$exempt);
    }

    private function format(string $value, bool $secure): string
    {
        if (trim($value) === '' || preg_match('/[;\r\n\s]/', $value) === 1) {
            throw new \InvalidArgumentException('Cookie value cannot be empty or contain control/separator characters.');
        }

        $parts = [
            $this->cookieName . '=' . $value,
            'Path=' . $this->path,
        ];
        if ($this->maxAge !== null) {
            $parts[] = 'Max-Age=' . $this->maxAge;
        }
        if ($secure) {
            $parts[] = 'Secure';
        }
        if ($this->httpOnly) {
            $parts[] = 'HttpOnly';
        }
        $parts[] = 'SameSite=' . $this->sameSite;

        return implode('; ', $parts);
    }
}
