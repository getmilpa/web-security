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

use Milpa\WebSecurity\FileRateLimitStore;
use Milpa\WebSecurity\InMemoryRateLimitStore;
use Milpa\WebSecurity\PathMatcher;
use Milpa\WebSecurity\RateLimitMiddleware;
use Milpa\WebSecurity\RateLimitStoreInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Who shares a count: every path of one client by default, each path on its own only when asked.
 */
final class RateLimitKeyTest extends TestCase
{
    private const int NOW = 1_700_000_000;

    private string $file;

    protected function setUp(): void
    {
        $this->file = sys_get_temp_dir() . '/milpa-rate-key-' . bin2hex(random_bytes(6)) . '.json';
    }

    protected function tearDown(): void
    {
        foreach ([$this->file, $this->file . '.lock'] as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
    }

    public function testWalkingDifferentUrlsReachesTheLimitAndLeavesOneBucket(): void
    {
        $limiter = self::limiter(new FileRateLimitStore($this->file));

        self::assertSame([200, 200, 429, 429], self::walk($limiter, '10.0.0.1', ['/items/1', '/items/2', '/items/3', '/']));
        self::assertSame(['10.0.0.1' => ['count' => 4, 'reset_at' => self::NOW + 60]], $this->buckets());
    }

    public function testClientsDoNotShareACount(): void
    {
        $limiter = self::limiter(new InMemoryRateLimitStore());

        self::assertSame([200, 200, 429], self::walk($limiter, '10.0.0.1', ['/a', '/b', '/c']));
        self::assertSame([200, 200, 429], self::walk($limiter, '10.0.0.2', ['/a', '/b', '/c']));
    }

    public function testForwardedHeadersDoNotNameTheClient(): void
    {
        $limiter = self::limiter(new FileRateLimitStore($this->file));
        $statuses = [];
        foreach (['198.51.100.1', '198.51.100.2', '198.51.100.3'] as $claimed) {
            $request = self::request('10.0.0.1', '/items')->withHeader('X-Forwarded-For', $claimed)
                ->withHeader('Forwarded', 'for=' . $claimed)->withHeader('X-Real-IP', $claimed);
            $statuses[] = self::send($limiter, $request)->getStatusCode();
        }

        self::assertSame([200, 200, 429], $statuses);
        self::assertSame(['10.0.0.1'], array_keys($this->buckets()));
    }

    public function testRequestsWithoutAnAddressShareOneCount(): void
    {
        $limiter = self::limiter(new FileRateLimitStore($this->file));
        foreach ([[], ['REMOTE_ADDR' => ''], ['REMOTE_ADDR' => 7]] as $at => $server) {
            $response = self::send($limiter, new ServerRequest('GET', '/' . $at, serverParams: $server));
            self::assertSame($at < 2 ? 200 : 429, $response->getStatusCode());
        }

        self::assertSame(['unknown'], array_keys($this->buckets()));
    }

    public function testTheHelpersNameTheirBuckets(): void
    {
        $request = self::request('2001:db8::1', '/items/1');
        self::assertSame('2001:db8::1', RateLimitMiddleware::byIp()($request));
        self::assertSame('2001:db8::1:/items/1', RateLimitMiddleware::byIpAndPath()($request));

        $anonymous = new ServerRequest('GET', '/items/1');
        self::assertSame('unknown', RateLimitMiddleware::byIp()($anonymous));
        self::assertSame('unknown:/items/1', RateLimitMiddleware::byIpAndPath()($anonymous));
    }

    public function testEachPathHasItsOwnCountOnlyWhenAsked(): void
    {
        $paths = ['/items/1', '/items/2', '/items/3', '/items/1', '/items/1'];

        self::assertSame([200, 200, 200, 200, 429], self::walk(self::limiter(new InMemoryRateLimitStore(), RateLimitMiddleware::byIpAndPath()), '10.0.0.1', $paths));
        self::assertSame([200, 200, 429, 429, 429], self::walk(self::limiter(new InMemoryRateLimitStore(), RateLimitMiddleware::byIp()), '10.0.0.1', $paths));
    }

    public function testPathsOutsideTheMatcherNeverReachTheStore(): void
    {
        $store = new InMemoryRateLimitStore();
        $limiter = self::limiter($store, matcher: new PathMatcher(onlyPrefixes: ['/login']));
        foreach (['/ping', '/items/1', '/loginx'] as $path) {
            self::assertSame([], self::send($limiter, self::request('10.0.0.1', $path))->getHeaders());
        }

        self::assertSame(0, $store->totalHits());
        self::assertSame([200, 200, 429], self::walk($limiter, '10.0.0.1', ['/login', '/login/reset', '/login']));
    }

    public function testADedicatedLimitWithItsOwnStoreCountsOnlyItsPrefix(): void
    {
        $login = self::limiter(new InMemoryRateLimitStore(), matcher: new PathMatcher(onlyPrefixes: ['/login']));
        $site = self::limiter(new InMemoryRateLimitStore(), limit: 5);
        $statuses = [];
        foreach (['/a', '/b', '/login', '/login', '/login', '/c'] as $path) {
            $request = self::request('10.0.0.1', $path);
            $statuses[] = $site->process($request, self::terminal(static fn (): ResponseInterface => self::send($login, $request)))->getStatusCode();
        }

        self::assertSame([200, 200, 200, 200, 429, 429], $statuses);
    }

    private static function limiter(RateLimitStoreInterface $store, ?\Closure $key = null, ?PathMatcher $matcher = null, int $limit = 2): RateLimitMiddleware
    {
        return new RateLimitMiddleware($store, new Psr17Factory(), $limit, 60, $key, $matcher, static fn (): int => self::NOW);
    }

    /**
     * @param list<string> $paths
     *
     * @return list<int>
     */
    private static function walk(RateLimitMiddleware $limiter, string $ip, array $paths): array
    {
        return array_map(static fn (string $path): int => self::send($limiter, self::request($ip, $path))->getStatusCode(), $paths);
    }

    private static function request(string $ip, string $path): ServerRequest
    {
        return new ServerRequest('GET', $path, serverParams: ['REMOTE_ADDR' => $ip]);
    }

    private static function send(RateLimitMiddleware $limiter, ServerRequestInterface $request): ResponseInterface
    {
        return $limiter->process($request, self::terminal(static fn (): ResponseInterface => new Response()));
    }

    /** @param \Closure(): ResponseInterface $answer */
    private static function terminal(\Closure $answer): RequestHandlerInterface
    {
        return new class ($answer) implements RequestHandlerInterface {
            /** @param \Closure(): ResponseInterface $answer */
            public function __construct(private readonly \Closure $answer)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return ($this->answer)();
            }
        };
    }

    /** @return array<string, array{count: int, reset_at: int}> */
    private function buckets(): array
    {
        /** @var array<string, array{count: int, reset_at: int}> $buckets */
        $buckets = json_decode((string) file_get_contents($this->file), true, 512, \JSON_THROW_ON_ERROR);

        return $buckets;
    }
}
