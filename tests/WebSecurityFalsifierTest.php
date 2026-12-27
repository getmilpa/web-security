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
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * F4.3 negative and positive falsifier for composable web security (`decisions/0649`, row `7d`).
 *
 * Proves:
 * 1. Missing or forged CSRF tokens on opted-in `POST` routes fail closed with `403`; valid token passes `200`.
 * 2. One client's requests share one count across paths; exceeding it fails closed with `429` + `Retry-After`,
 *    and the count resets once the window elapses.
 * 3. Opted-in stateful routes emit hardened `__Host-` `Set-Cookie` (`Secure; HttpOnly; SameSite=Lax`) and
 *    `Cache-Control: no-store, private` + `X-Frame-Options: DENY`.
 * 4. Unopted routes (`/ping`) passing through the EXACT same middleware pipeline gain ZERO cookies,
 *    ZERO CSRF token attributes, and ZERO rate-limit store writes.
 */
final class WebSecurityFalsifierTest extends TestCase
{
    public function testCsrfRateLimitSessionHardeningAndZeroCookiesOnUnoptedPingRoute(): void
    {
        $factory = new Psr17Factory();
        $csrfStore = new InMemoryCsrfTokenStore();
        $rateStore = new InMemoryRateLimitStore();
        $now = 1_700_000_000;
        $clock = static function () use (&$now): int {
            return $now;
        };

        $matcher = new PathMatcher(onlyPrefixes: ['/account', '/auth'], excludePaths: ['/ping', '/account/public']);

        $pipeline = [
            new RateLimitMiddleware($rateStore, $factory, limit: 3, windowSeconds: 60, matcher: $matcher, clock: $clock),
            new CsrfMiddleware($csrfStore, $factory, matcher: $matcher),
            new SessionHardeningMiddleware(new SessionCookiePolicy(maxAge: 3600), matcher: $matcher),
        ];

        $terminal = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Response(200, ['Content-Type' => 'application/json'], json_encode([
                    'ok' => true,
                    'path' => $request->getUri()->getPath(),
                    'csrf' => $request->getAttribute(CsrfMiddleware::TOKEN_ATTRIBUTE),
                ], \JSON_THROW_ON_ERROR));
            }
        };

        // 1. Unopted /ping route: ZERO cookies, ZERO CSRF token, ZERO rate-limit store hits!
        $ping = $this->dispatch($pipeline, $terminal, new ServerRequest('GET', '/ping', serverParams: ['REMOTE_ADDR' => '10.0.0.1']));
        self::assertSame(200, $ping->getStatusCode());
        self::assertSame([], $ping->getHeader('Set-Cookie'));
        self::assertSame('', $ping->getHeaderLine('X-RateLimit-Limit'));
        self::assertSame('', $ping->getHeaderLine('X-Frame-Options'));
        self::assertSame(0, $rateStore->totalHits());
        self::assertStringContainsString('"csrf":null', (string) $ping->getBody());

        // Excluded sub-path under opted prefix also stays stateless.
        $publicSub = $this->dispatch($pipeline, $terminal, (new ServerRequest('GET', '/account/public'))->withAttribute('milpa.session_id', 'sess-1'));
        self::assertSame(200, $publicSub->getStatusCode());
        self::assertSame([], $publicSub->getHeader('Set-Cookie'));
        self::assertSame(0, $rateStore->totalHits());

        // 2. Opted-in GET /account/settings with active session issues CSRF token + hardened Set-Cookie + headers.
        $getAccount = $this->dispatch(
            $pipeline,
            $terminal,
            (new ServerRequest('GET', '/account/settings', serverParams: ['REMOTE_ADDR' => '10.0.0.1']))
                ->withAttribute('milpa.session_id', 'sess-alpha'),
        );
        self::assertSame(200, $getAccount->getStatusCode());
        /** @var array{ok: bool, csrf: string} $getBody */
        $getBody = json_decode((string) $getAccount->getBody(), true, 512, \JSON_THROW_ON_ERROR);
        self::assertNotEmpty($getBody['csrf']);
        $cookie = $getAccount->getHeaderLine('Set-Cookie');
        self::assertStringContainsString('__Host-milpa_session=sess-alpha', $cookie);
        self::assertStringContainsString('Path=/', $cookie);
        self::assertStringContainsString('Max-Age=3600', $cookie);
        self::assertStringContainsString('Secure', $cookie);
        self::assertStringContainsString('HttpOnly', $cookie);
        self::assertStringContainsString('SameSite=Lax', $cookie);
        self::assertSame('no-store, private', $getAccount->getHeaderLine('Cache-Control'));
        self::assertSame('Cookie', $getAccount->getHeaderLine('Vary'));
        self::assertSame('nosniff', $getAccount->getHeaderLine('X-Content-Type-Options'));
        self::assertSame('DENY', $getAccount->getHeaderLine('X-Frame-Options'));
        self::assertSame('2', $getAccount->getHeaderLine('X-RateLimit-Remaining'));

        // 3. POST /account/update with missing/forged CSRF token fails closed with 403.
        $forged = $this->dispatch(
            $pipeline,
            $terminal,
            (new ServerRequest('POST', '/account/update', ['X-CSRF-Token' => 'forged'], serverParams: ['REMOTE_ADDR' => '10.0.0.1']))
                ->withAttribute('milpa.session_id', 'sess-alpha'),
        );
        self::assertSame(403, $forged->getStatusCode());
        self::assertStringContainsString('csrf_token_mismatch', (string) $forged->getBody());
        self::assertSame('1', $forged->getHeaderLine('X-RateLimit-Remaining'));

        // 4. POST /account/update with valid token succeeds (hit #3 of 3 for this client, across two paths).
        $validPost = $this->dispatch(
            $pipeline,
            $terminal,
            (new ServerRequest('POST', '/account/update', serverParams: ['REMOTE_ADDR' => '10.0.0.1']))
                ->withAttribute('milpa.session_id', 'sess-alpha')
                ->withParsedBody(['_csrf' => $getBody['csrf']]),
        );
        self::assertSame(200, $validPost->getStatusCode());
        self::assertSame('3', $validPost->getHeaderLine('X-RateLimit-Limit'));
        self::assertSame('0', $validPost->getHeaderLine('X-RateLimit-Remaining'));

        // 5. A fourth request inside the same 60s window fails closed with 429 Too Many Requests.
        $throttled = $this->dispatch(
            $pipeline,
            $terminal,
            (new ServerRequest('POST', '/account/update', ['X-CSRF-Token' => $getBody['csrf']], serverParams: ['REMOTE_ADDR' => '10.0.0.1']))
                ->withAttribute('milpa.session_id', 'sess-alpha'),
        );
        self::assertSame(429, $throttled->getStatusCode());
        self::assertSame('60', $throttled->getHeaderLine('Retry-After'));
        self::assertSame('0', $throttled->getHeaderLine('X-RateLimit-Remaining'));
        self::assertStringContainsString('rate_limit_exceeded', (string) $throttled->getBody());

        // 6. After window expires (t + 60s), the same route succeeds again.
        $now += 60;
        $recovered = $this->dispatch(
            $pipeline,
            $terminal,
            (new ServerRequest('POST', '/account/update', ['X-CSRF-Token' => $getBody['csrf']], serverParams: ['REMOTE_ADDR' => '10.0.0.1']))
                ->withAttribute('milpa.session_id', 'sess-alpha'),
        );
        self::assertSame(200, $recovered->getStatusCode());
        self::assertSame('2', $recovered->getHeaderLine('X-RateLimit-Remaining'));
    }

    /**
     * @param list<MiddlewareInterface> $middlewares
     */
    private function dispatch(array $middlewares, RequestHandlerInterface $terminal, ServerRequestInterface $request): ResponseInterface
    {
        $next = $terminal;
        foreach (array_reverse($middlewares) as $middleware) {
            $currentNext = $next;
            $next = new class ($middleware, $currentNext) implements RequestHandlerInterface {
                public function __construct(
                    private readonly MiddlewareInterface $middleware,
                    private readonly RequestHandlerInterface $next,
                ) {
                }

                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    return $this->middleware->process($request, $this->next);
                }
            };
        }

        return $next->handle($request);
    }
}
