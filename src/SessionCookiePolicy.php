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
 * Immutable hardened session cookie specification validating RFC cookie prefix and SameSite invariants fail-closed.
 */
final readonly class SessionCookiePolicy
{
    /**
     * @param 'Strict'|'Lax'|'None' $sameSite
     */
    public function __construct(
        public string $cookieName = '__Host-milpa_session',
        public bool $httpOnly = true,
        public bool $secure = true,
        public string $sameSite = 'Lax',
        public string $path = '/',
        public ?int $maxAge = null,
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
        if ($maxAge !== null && $maxAge < 0) {
            throw new \InvalidArgumentException('maxAge must be >= 0 when set.');
        }
    }

    /**
     * Formats a RFC 6265 `Set-Cookie` header value using this policy.
     */
    public function formatSetCookie(string $value): string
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
        if ($this->secure) {
            $parts[] = 'Secure';
        }
        if ($this->httpOnly) {
            $parts[] = 'HttpOnly';
        }
        $parts[] = 'SameSite=' . $this->sameSite;

        return implode('; ', $parts);
    }
}
