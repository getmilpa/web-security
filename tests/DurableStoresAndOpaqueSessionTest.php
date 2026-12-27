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
use Milpa\WebSecurity\FileCsrfTokenStore;
use Milpa\WebSecurity\FileRateLimitStore;
use Milpa\WebSecurity\InMemoryCsrfTokenStore;
use Milpa\WebSecurity\OpaqueSessionMiddleware;
use Milpa\WebSecurity\PathMatcher;
use Milpa\WebSecurity\RateLimitMiddleware;
use Milpa\WebSecurity\SessionCookiePolicy;
use Milpa\WebSecurity\SessionHardeningMiddleware;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class DurableStoresAndOpaqueSessionTest extends TestCase
{
    private string $tempDir;

    protected function setUp(): void
    {
        $this->tempDir = sys_get_temp_dir() . '/milpa-websec-' . bin2hex(random_bytes(5));
        mkdir($this->tempDir, 0o775, true);
    }

    protected function tearDown(): void
    {
        self::removeDir($this->tempDir);
    }

    public function testFileCsrfTokenStorePersistsAcrossInstancesExpiresForgetsAndConsumesOnce(): void
    {
        $now = 1_700_000_000;
        $clock = static function () use (&$now): int {
            return $now;
        };
        $path = $this->tempDir . '/nested-csrf/csrf.json';

        $writer = new FileCsrfTokenStore($path, ttlSeconds: 60, clock: $clock);
        $token = $writer->rotate('sid-1');

        // Separate instance reads persisted token from disk.
        $reader = new FileCsrfTokenStore($path, ttlSeconds: 60, clock: $clock);
        self::assertSame($token, $reader->get('sid-1'));

        // Single-use consume succeeds strictly once.
        self::assertFalse($reader->consume('sid-1', 'wrong-token'));
        self::assertTrue($reader->consume('sid-1', $token));
        self::assertFalse($reader->consume('sid-1', $token));
        self::assertNull($reader->get('sid-1'));

        // Forget removes active token explicitly.
        $writer->set('sid-forget', 'tok-forget');
        self::assertSame('tok-forget', $reader->get('sid-forget'));
        $writer->forget('sid-forget');
        self::assertNull($reader->get('sid-forget'));

        // TTL expiry hides stale tokens and prunes them on subsequent mutation.
        $expiring = $writer->rotate('sid-2');
        self::assertSame($expiring, $reader->get('sid-2'));
        $now += 61;
        self::assertNull($reader->get('sid-2'));
        self::assertFalse($reader->consume('sid-2', $expiring));

        // Default wall clock path also works cleanly.
        $wallStore = new FileCsrfTokenStore($this->tempDir . '/wall-csrf.json');
        $wallTok = $wallStore->rotate('wall-sid');
        self::assertSame($wallTok, $wallStore->get('wall-sid'));
    }

    #[TestWith(['sid-42'])]
    #[TestWith(['42'])]
    #[TestWith(['0'])]
    #[TestWith(['-7'])]
    #[TestWith(['007'])]
    public function testASessionKeyBehavesTheSameInTheFileAsInMemory(string $sessionId): void
    {
        $memory = new InMemoryCsrfTokenStore();
        self::assertSame($memory->get($sessionId), $this->csrf()->get($sessionId));
        foreach (['first', 'second'] as $token) {
            $memory->set($sessionId, $token);
            $this->csrf()->set($sessionId, $token);
            self::assertSame($memory->get($sessionId), $this->csrf()->get($sessionId));
        }
        self::assertSame($this->csrf()->rotate($sessionId), $this->csrf()->get($sessionId));
    }

    #[TestWith(['42'])]
    #[TestWith(['0'])]
    #[TestWith(['-7'])]
    #[TestWith(['007'])]
    public function testATokenUnderANumericSessionIsConsumedOnceAndForgottenAlone(string $sessionId): void
    {
        $this->csrf()->set('1', 'neighbour');
        $this->csrf()->set($sessionId, 'token');
        self::assertFalse($this->csrf()->consume($sessionId, 'wrong'));
        self::assertTrue($this->csrf()->consume($sessionId, 'token'));
        self::assertFalse($this->csrf()->consume($sessionId, 'token'));

        $this->csrf()->set($sessionId, 'again');
        $this->csrf()->forget($sessionId);
        self::assertNull($this->csrf()->get($sessionId));
        self::assertSame('neighbour', $this->csrf()->get('1'));
    }

    public function testNumericSessionsStillExpire(): void
    {
        $at = fn (int $now): FileCsrfTokenStore => new FileCsrfTokenStore($this->tempDir . '/csrf.json', 60, static fn (): int => $now);
        $at(1_000)->set('42', 'token');

        self::assertSame('token', $at(1_059)->get('42'));
        self::assertNull($at(1_060)->get('42'));
        $at(1_060)->set('7', 'later');
        self::assertStringNotContainsString('"42"', (string) file_get_contents($this->tempDir . '/csrf.json'));
    }

    public function testSessionsZeroAndOneAloneStayAnObjectAndAnEarlierListIsStillRead(): void
    {
        $file = $this->tempDir . '/csrf.json';
        file_put_contents($file, json_encode([['token' => 'kept', 'expires_at' => null]], \JSON_THROW_ON_ERROR));
        self::assertSame('kept', $this->csrf()->get('0'));

        $this->csrf()->set('1', 'next');
        self::assertStringStartsWith('{', (string) file_get_contents($file));
        self::assertSame(['kept', 'next'], [$this->csrf()->get('0'), $this->csrf()->get('1')]);
    }

    public function testAFormOfANumericSessionIsAcceptedByTheNextProcess(): void
    {
        $psr17 = new Psr17Factory();
        $terminal = new class ($psr17) implements RequestHandlerInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $token = $request->getAttribute(CsrfMiddleware::TOKEN_ATTRIBUTE);

                return $this->factory->createResponse(200)->withHeader('Token', \is_string($token) ? $token : '');
            }
        };
        $send = fn (string $method, string $token = ''): ResponseInterface => (new CsrfMiddleware($this->csrf(), $psr17))->process(
            $psr17->createServerRequest($method, '/form')->withAttribute('milpa.session_id', '42')->withHeader('X-CSRF-Token', $token),
            $terminal,
        );

        $token = $send('GET')->getHeaderLine('Token');
        self::assertNotSame('', $token);
        self::assertSame($token, $send('GET')->getHeaderLine('Token'));
        self::assertSame(200, $send('POST', $token)->getStatusCode());
        self::assertSame(403, $send('POST', 'forged')->getStatusCode());
    }

    public function testFileCsrfTokenStoreGuardsInvalidInputsAndCorruptedJson(): void
    {
        $caught = 0;
        try {
            new FileCsrfTokenStore('   ');
        } catch (\InvalidArgumentException) {
            ++$caught;
        }
        try {
            new FileCsrfTokenStore($this->tempDir . '/bad-ttl.json', ttlSeconds: 0);
        } catch (\InvalidArgumentException) {
            ++$caught;
        }
        try {
            (new FileCsrfTokenStore($this->tempDir . '/empty-args.json'))->set('', 'tok');
        } catch (\InvalidArgumentException) {
            ++$caught;
        }

        $corrupt = $this->tempDir . '/corrupt-csrf.json';
        file_put_contents($corrupt, '{invalid-json');
        try {
            (new FileCsrfTokenStore($corrupt))->get('sid');
        } catch (\RuntimeException) {
            ++$caught;
        }

        self::assertSame(4, $caught);
    }

    public function testFileRateLimitStorePersistsAcrossInstancesResetsAndGuardsInvalidInputs(): void
    {
        $path = $this->tempDir . '/nested-rl/ratelimit.json';
        $psr17 = new Psr17Factory();
        $now = 1_700_000_100;
        $okHandler = new class ($psr17) implements RequestHandlerInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse(200);
            }
        };

        $req = $psr17->createServerRequest('POST', '/api/webhooks', ['REMOTE_ADDR' => '127.0.0.1']);

        // Hit 1 and 2 across distinct store instances (simulating separate PHP-FPM workers).
        $m1 = new RateLimitMiddleware(new FileRateLimitStore($path), $psr17, limit: 2, windowSeconds: 60, clock: static fn (): int => $now);
        $m2 = new RateLimitMiddleware(new FileRateLimitStore($path), $psr17, limit: 2, windowSeconds: 60, clock: static fn (): int => $now);
        $m3 = new RateLimitMiddleware(new FileRateLimitStore($path), $psr17, limit: 2, windowSeconds: 60, clock: static fn (): int => $now);

        self::assertSame(200, $m1->process($req, $okHandler)->getStatusCode());
        self::assertSame(200, $m2->process($req, $okHandler)->getStatusCode());
        $limited = $m3->process($req, $okHandler);
        self::assertSame(429, $limited->getStatusCode());
        self::assertSame('0', $limited->getHeaderLine('X-RateLimit-Remaining'));

        // Explicit reset clears the bucket immediately.
        (new FileRateLimitStore($path))->reset('127.0.0.1');
        self::assertSame(200, $m3->process($req, $okHandler)->getStatusCode());

        // Window rolls over cleanly and prunes expired bucket.
        $m4 = new RateLimitMiddleware(new FileRateLimitStore($path), $psr17, limit: 2, windowSeconds: 60, clock: static fn (): int => $now + 61);
        self::assertSame(200, $m4->process($req, $okHandler)->getStatusCode());

        // Guard checks on empty path, invalid window, and corrupted JSON.
        $caught = 0;
        try {
            new FileRateLimitStore('  ');
        } catch (\InvalidArgumentException) {
            ++$caught;
        }
        try {
            (new FileRateLimitStore($path))->hit('k', 0, $now);
        } catch (\InvalidArgumentException) {
            ++$caught;
        }
        $corrupt = $this->tempDir . '/corrupt-rl.json';
        file_put_contents($corrupt, 'not-json');
        try {
            (new FileRateLimitStore($corrupt))->hit('k', 60, $now);
        } catch (\RuntimeException) {
            ++$caught;
        }
        self::assertSame(3, $caught);
    }

    public function testOpaqueSessionMiddlewareComposesWithHardeningAndCsrfWithoutTouchingStatelessRoutes(): void
    {
        $psr17 = new Psr17Factory();
        $policy = new SessionCookiePolicy(cookieName: '__Host-milpa_form_sid', httpOnly: true, secure: true, sameSite: 'Lax', path: '/');
        $matcher = new PathMatcher(onlyPrefixes: ['/forms']);
        $csrfStore = new FileCsrfTokenStore($this->tempDir . '/csrf-compose.json');

        $opaque = new OpaqueSessionMiddleware($policy, $matcher);
        $hardening = new SessionHardeningMiddleware($policy, $matcher);
        $csrf = new CsrfMiddleware($csrfStore, $psr17, matcher: $matcher);

        $dispatch = static function (ServerRequestInterface $request) use ($opaque, $hardening, $csrf, $psr17): ResponseInterface {
            $tip = new class ($psr17) implements RequestHandlerInterface {
                public function __construct(private readonly Psr17Factory $factory)
                {
                }

                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    $res = $this->factory->createResponse(200);
                    $token = $request->getAttribute(CsrfMiddleware::TOKEN_ATTRIBUTE);
                    $res->getBody()->write(\is_string($token) ? $token : '');

                    return $res;
                }
            };

            $h3 = new class ($csrf, $tip) implements RequestHandlerInterface {
                public function __construct(private readonly CsrfMiddleware $m, private readonly RequestHandlerInterface $next)
                {
                }

                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    return $this->m->process($request, $this->next);
                }
            };

            $h2 = new class ($hardening, $h3) implements RequestHandlerInterface {
                public function __construct(private readonly SessionHardeningMiddleware $m, private readonly RequestHandlerInterface $next)
                {
                }

                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    return $this->m->process($request, $this->next);
                }
            };

            return $opaque->process($request, $h2);
        };

        // Disabled middleware passes through untouched.
        $disabled = new OpaqueSessionMiddleware($policy, $matcher, enabled: false);
        $disabledRes = $disabled->process(
            $psr17->createServerRequest('GET', '/forms/reserve'),
            new class ($psr17) implements RequestHandlerInterface {
                public function __construct(private readonly Psr17Factory $factory)
                {
                }

                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    $res = $this->factory->createResponse(200);
                    $res->getBody()->write($request->getAttribute('milpa.session_id') === null ? 'none' : 'present');

                    return $res;
                }
            },
        );
        self::assertSame('none', (string) $disabledRes->getBody());

        // Unopted stateless route emits ZERO Set-Cookie and ZERO CSRF tokens.
        $ping = $dispatch($psr17->createServerRequest('GET', '/api/ping'));
        self::assertSame(200, $ping->getStatusCode());
        self::assertSame('', $ping->getHeaderLine('Set-Cookie'));
        self::assertSame('', (string) $ping->getBody());

        // Matched GET mints opaque session cookie and CSRF token.
        $formGet = $dispatch($psr17->createServerRequest('GET', '/forms/reserve'));
        self::assertSame(200, $formGet->getStatusCode());
        $setCookie = $formGet->getHeaderLine('Set-Cookie');
        self::assertMatchesRegularExpression('/__Host-milpa_form_sid=([a-f0-9]{32})/', $setCookie);
        preg_match('/__Host-milpa_form_sid=([a-f0-9]{32})/', $setCookie, $m);
        $sid = $m[1] ?? '';
        $csrfToken = (string) $formGet->getBody();
        self::assertNotSame('', $csrfToken);

        // Matched POST without session cookie fails closed with 403 (never mints on POST).
        $noCookiePost = $dispatch($psr17->createServerRequest('POST', '/forms/reserve')->withParsedBody(['_csrf' => $csrfToken]));
        self::assertSame(403, $noCookiePost->getStatusCode());

        // Matched POST with valid cookie + CSRF token passes!
        $validPost = $dispatch(
            $psr17->createServerRequest('POST', '/forms/reserve')
                ->withCookieParams(['__Host-milpa_form_sid' => $sid])
                ->withParsedBody(['_csrf' => $csrfToken]),
        );
        self::assertSame(200, $validPost->getStatusCode());
    }

    private static function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $path = $dir . '/' . $entry;
            if (is_dir($path)) {
                self::removeDir($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }

    /** A new instance on the same file, as another process would open it. */
    private function csrf(): FileCsrfTokenStore
    {
        return new FileCsrfTokenStore($this->tempDir . '/csrf.json');
    }
}
