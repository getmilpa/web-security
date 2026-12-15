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

namespace Milpa\WebSecurity\Tests;

use Milpa\WebSecurity\CsrfMiddleware;
use Milpa\WebSecurity\InMemoryCsrfTokenStore;
use Milpa\WebSecurity\InMemoryRateLimitStore;
use Milpa\WebSecurity\PathMatcher;
use Milpa\WebSecurity\RateLimitMiddleware;
use Milpa\WebSecurity\SessionCookiePolicy;
use Milpa\WebSecurity\SessionHardeningMiddleware;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Unit and edge-case tests covering disabled bypass, policy validation, matcher rules, and custom key resolvers.
 */
final class WebSecurityContractTest extends TestCase
{
    public function testDisabledMiddlewaresPassThroughUntouchedAndSessionlessCsrfFailsClosed(): void
    {
        $factory = new Psr17Factory();
        $ok = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Response(200, [], 'ok');
            }
        };

        $csrfOff = new CsrfMiddleware(new InMemoryCsrfTokenStore(), $factory, enabled: false);
        self::assertSame(200, $csrfOff->process(new ServerRequest('POST', '/any'), $ok)->getStatusCode());

        $sessionOff = new SessionHardeningMiddleware(new SessionCookiePolicy(), enabled: false);
        self::assertSame([], $sessionOff->process((new ServerRequest('GET', '/any'))->withAttribute('milpa.session_id', 's1'), $ok)->getHeader('Set-Cookie'));

        $rateStore = new InMemoryRateLimitStore();
        $rateOff = new RateLimitMiddleware($rateStore, $factory, limit: 1, windowSeconds: 60, enabled: false);
        self::assertSame(200, $rateOff->process(new ServerRequest('POST', '/any'), $ok)->getStatusCode());
        self::assertSame(0, $rateStore->totalHits());

        // Safe request without session id does not issue CSRF token; unsafe request without session fails 403.
        $csrfStore = new InMemoryCsrfTokenStore();
        $csrfStore->set('sess-explicit', 'fixed-token');
        self::assertSame('fixed-token', $csrfStore->get('sess-explicit'));

        $csrf = new CsrfMiddleware($csrfStore, $factory);
        self::assertSame(200, $csrf->process(new ServerRequest('GET', '/page'), $ok)->getStatusCode());
        $noSession = $csrf->process(new ServerRequest('POST', '/submit'), $ok);
        self::assertSame(403, $noSession->getStatusCode());
        self::assertStringContainsString('csrf_missing_session', (string) $noSession->getBody());

        // Active session with completely missing CSRF header & form field also fails closed 403.
        $noToken = $csrf->process((new ServerRequest('POST', '/submit'))->withAttribute('milpa.session_id', 'sess-explicit'), $ok);
        self::assertSame(403, $noToken->getStatusCode());
        self::assertStringContainsString('csrf_token_mismatch', (string) $noToken->getBody());

        // Default key resolver handles requests with no REMOTE_ADDR server param cleanly.
        $rateNoRemote = new RateLimitMiddleware(new InMemoryRateLimitStore(), $factory, limit: 2, windowSeconds: 60);
        self::assertSame(200, $rateNoRemote->process(new ServerRequest('GET', '/open'), $ok)->getStatusCode());

        // SessionHardening without session attribute emits zero Set-Cookie headers.
        $hardening = new SessionHardeningMiddleware();
        self::assertSame([], $hardening->process(new ServerRequest('GET', '/page'), $ok)->getHeader('Set-Cookie'));
    }

    public function testSessionCookiePolicyAndRateLimitMiddlewareFailClosedOnInvalidConfig(): void
    {
        $policy = new SessionCookiePolicy(cookieName: 'sid', httpOnly: false, secure: false, sameSite: 'Strict', path: '/app');
        self::assertSame('sid=abc123; Path=/app; SameSite=Strict', $policy->formatSetCookie('abc123'));

        $invalidPolicies = [
            static fn (): SessionCookiePolicy => new SessionCookiePolicy(cookieName: 'bad;name'),
            static fn (): SessionCookiePolicy => new SessionCookiePolicy(cookieName: '__Host-s', secure: false),
            static fn (): SessionCookiePolicy => new SessionCookiePolicy(cookieName: '__Host-s', secure: true, path: '/sub'),
            static fn (): SessionCookiePolicy => new SessionCookiePolicy(cookieName: 's', secure: false, sameSite: 'None'),
            static fn (): SessionCookiePolicy => new SessionCookiePolicy(cookieName: 's', maxAge: -1),
        ];
        foreach ($invalidPolicies as $build) {
            try {
                $build();
                self::fail('Expected InvalidArgumentException.');
            } catch (\InvalidArgumentException) {
                // Expected.
            }
        }

        try {
            $policy->formatSetCookie("bad\r\nvalue");
            self::fail('Expected InvalidArgumentException on header injection cookie value.');
        } catch (\InvalidArgumentException) {
            // Expected.
        }

        $factory = new Psr17Factory();
        $store = new InMemoryRateLimitStore();
        try {
            new RateLimitMiddleware($store, $factory, limit: 0, windowSeconds: 60);
            self::fail('Expected InvalidArgumentException for limit < 1.');
        } catch (\InvalidArgumentException) {
            // Expected.
        }
        try {
            new RateLimitMiddleware($store, $factory, limit: 1, windowSeconds: 0);
            self::fail('Expected InvalidArgumentException for windowSeconds < 1.');
        } catch (\InvalidArgumentException) {
            // Expected.
        }

        // Custom key resolver + default PathMatcher matches all paths.
        $matcherAll = new PathMatcher();
        self::assertTrue($matcherAll->matches('/anything'));
        $rate = new RateLimitMiddleware(
            $store,
            $factory,
            limit: 5,
            windowSeconds: 60,
            keyResolver: static fn (ServerRequestInterface $r): string => 'tenant:' . (string) $r->getAttribute('tenant', 'anon'),
        );
        $ok = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Response(200, [], 'ok');
            }
        };
        $res = $rate->process((new ServerRequest('GET', '/api'))->withAttribute('tenant', 't1'), $ok);
        self::assertSame(200, $res->getStatusCode());
        self::assertSame('4', $res->getHeaderLine('X-RateLimit-Remaining'));
    }
}
