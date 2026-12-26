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
use Milpa\WebSecurity\OpaqueSessionMiddleware;
use Milpa\WebSecurity\PathMatcher;
use Milpa\WebSecurity\RateLimitMiddleware;
use Milpa\WebSecurity\SessionCookiePolicy;
use Milpa\WebSecurity\SessionHardeningMiddleware;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * A matcher reads its entries the way a router reads a route: the slashes at the ends of a path do not make another path,
 * and a whole segment written `{name}` stands for any one segment.
 */
final class PathMatcherTest extends TestCase
{
    #[DataProvider('prefixes')]
    public function testAPrefixCoversItsPathAndWhatIsBelowHoweverItsSlashesAreWritten(string $prefix, string $path, bool $covered): void
    {
        self::assertSame($covered, (new PathMatcher(onlyPrefixes: [$prefix]))->matches($path));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function prefixes(): iterable
    {
        foreach (['/rentals/book', '/rentals/book/', '/rentals/book//', 'rentals/book', '//rentals/book'] as $prefix) {
            yield "«{$prefix}» covers its path" => [$prefix, '/rentals/book', true];
            yield "«{$prefix}» covers its path with a last slash" => [$prefix, '/rentals/book/', true];
            yield "«{$prefix}» covers its path with two first slashes" => [$prefix, '//rentals/book', true];
            yield "«{$prefix}» covers what is below" => [$prefix, '/rentals/book/7', true];
            yield "«{$prefix}» leaves a longer name out" => [$prefix, '/rentals/books', false];
            yield "«{$prefix}» leaves a longer name below out" => [$prefix, '/rentals/books/7', false];
            yield "«{$prefix}» leaves its parent out" => [$prefix, '/rentals', false];
            yield "«{$prefix}» leaves the same name elsewhere out" => [$prefix, '/api/rentals/book', false];
            yield "«{$prefix}» leaves another case out" => [$prefix, '/Rentals/Book', false];
            yield "«{$prefix}» leaves the root out" => [$prefix, '/', false];
        }
        foreach (['/', '//', '///', ''] as $root) {
            yield "«{$root}» covers the root" => [$root, '/', true];
            yield "«{$root}» covers a request with no path" => [$root, '', true];
            yield "«{$root}» covers everything" => [$root, '/rentals/book', true];
        }
    }

    #[DataProvider('prefixesWithPlaceholders')]
    public function testAPlaceholderStandsForOneSegmentAsInARoute(string $prefix, string $path, bool $covered): void
    {
        self::assertSame($covered, (new PathMatcher(onlyPrefixes: [$prefix]))->matches($path));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function prefixesWithPlaceholders(): iterable
    {
        foreach (['/units/{unit}/book', '/units/{unit}/book/', 'units/{unit}/book'] as $prefix) {
            yield "«{$prefix}» covers any value" => [$prefix, '/units/7/book', true];
            yield "«{$prefix}» covers any value with a last slash" => [$prefix, '/units/7/book/', true];
            yield "«{$prefix}» covers what is below" => [$prefix, '/units/7/book/confirm', true];
            yield "«{$prefix}» covers an empty value, which a router serves" => [$prefix, '/units//book', true];
            yield "«{$prefix}» leaves a longer name out" => [$prefix, '/units/7/books', false];
            yield "«{$prefix}» leaves the list out" => [$prefix, '/units', false];
            yield "«{$prefix}» leaves its neighbor out" => [$prefix, '/units/health', false];
            yield "«{$prefix}» leaves one unit out" => [$prefix, '/units/7', false];
            yield "«{$prefix}» leaves two segments for one out" => [$prefix, '/units/7/8/book', false];
            yield "«{$prefix}» leaves an empty segment beside the value out" => [$prefix, '/units//7/book', false];
            yield "«{$prefix}» leaves another first segment out" => [$prefix, '/rooms/7/book', false];
            yield "«{$prefix}» leaves the root out" => [$prefix, '/', false];
        }
        yield 'first: any value' => ['/{tenant}/book', '/acme/book', true];
        yield 'first: not without it' => ['/{tenant}/book', '/book', false];
        yield 'first: nor when it is only a slash' => ['/{tenant}/book', '//book', false];
        yield 'last: any value' => ['/units/{unit}', '/units/7', true];
        yield 'last: not the list' => ['/units/{unit}', '/units', false];
        yield 'last: not the list with a last slash' => ['/units/{unit}', '/units/', false];
        yield 'alone: any path' => ['/{form}', '/book', true];
        yield 'alone: the root, which a router serves' => ['/{form}', '/', true];
        yield 'two in a row' => ['/{tenant}/{unit}/book', '/acme/7/book', true];
        yield 'two in a row need two' => ['/{tenant}/{unit}/book', '/acme/book', false];
        yield 'part of a segment is literal' => ['/pre-{id}/book', '/pre-7/book', false];
        yield 'part of a segment is itself' => ['/pre-{id}/book', '/pre-{id}/book', true];
        yield 'after a placeholder is literal' => ['/{id}.json', '/7.json', false];
        yield 'no name is literal' => ['/units/{}/book', '/units/7/book', false];
        yield 'a name with a dash is literal' => ['/units/{unit-id}/book', '/units/7/book', false];
        yield 'an optional mark is literal' => ['/units/{unit?}/book', '/units/7/book', false];
    }

    #[DataProvider('exclusions')]
    public function testAnExclusionTakesOutItsPathAndWhatIsBelowAndNothingElse(string $excluded, string $path, bool $covered): void
    {
        self::assertSame($covered, (new PathMatcher(excludePaths: [$excluded]))->matches($path));
        self::assertSame($covered, (new PathMatcher(onlyPrefixes: ['/'], excludePaths: [$excluded]))->matches($path), 'the same beside a prefix');
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function exclusions(): iterable
    {
        foreach (['/ping', '/ping/', '/ping//'] as $excluded) {
            yield "«{$excluded}» takes its path out" => [$excluded, '/ping', false];
            yield "«{$excluded}» takes its path with a last slash out" => [$excluded, '/ping/', false];
            yield "«{$excluded}» takes what is below out" => [$excluded, '/ping/deep', false];
            yield "«{$excluded}» keeps a longer name" => [$excluded, '/pings', true];
            yield "«{$excluded}» keeps the same name elsewhere" => [$excluded, '/api/ping', true];
            yield "«{$excluded}» keeps the root" => [$excluded, '/', true];
        }
        foreach (['/', '//', '///'] as $root) {
            yield "«{$root}» takes the root out" => [$root, '/', false];
            yield "«{$root}» keeps everything below" => [$root, '/rentals/book', true];
        }
        yield 'two first slashes are the same path' => ['/ping', '//ping', false];
        yield 'a placeholder takes any value out' => ['/units/{unit}/health', '/units/7/health', false];
        yield 'a placeholder takes what is below out' => ['/units/{unit}/health/', '/units/7/health/deep', false];
        yield 'a placeholder keeps a longer name' => ['/units/{unit}/health', '/units/7/healthy', true];
        yield 'a placeholder keeps its neighbor' => ['/units/{unit}/health', '/units/7/book', true];
        yield 'a placeholder keeps the parent' => ['/units/{unit}/health', '/units/7', true];
        yield 'a placeholder keeps an empty value' => ['/units/{unit}/health', '/units//health', true];
        yield 'a last placeholder keeps the list' => ['/units/{unit}', '/units/', true];
        yield 'a first placeholder keeps the path without it' => ['/{tenant}/book', '//book', true];
        yield 'a placeholder alone keeps the root' => ['/{page}', '/', true];
        yield 'a placeholder alone keeps a request with no path' => ['/{page}', '', true];
        yield 'a placeholder with no first slash names no path' => ['{page}', '/ping', true];
        yield 'part of a segment is literal' => ['/pre-{id}', '/pre-7', true];
        yield 'an empty entry keeps the root' => ['', '/', true];
        yield 'an empty entry keeps a request with no path' => ['', '', true];
        yield 'an empty entry keeps everything' => ['', '/rentals/book', true];
        yield 'an entry with no first slash names no path' => ['ping', '/ping', true];
    }

    public function testAnExclusionWinsOverThePrefixThatHoldsIt(): void
    {
        $matcher = new PathMatcher(onlyPrefixes: ['/account/'], excludePaths: ['/account/public/']);

        self::assertTrue($matcher->matches('/account'));
        self::assertTrue($matcher->matches('/account/settings'));
        self::assertFalse($matcher->matches('/account/public'));
        self::assertFalse($matcher->matches('/account/public/logo'));
        self::assertTrue($matcher->matches('/account/publications'));
        self::assertSame([['/account/'], ['/account/public/']], [$matcher->onlyPrefixes, $matcher->excludePaths], 'the entries are kept as they were written');
    }

    public function testAnExclusionWithAPlaceholderWinsOverThePrefixThatHoldsIt(): void
    {
        $matcher = new PathMatcher(onlyPrefixes: ['/units/{unit}'], excludePaths: ['/units/{unit}/health']);

        self::assertTrue($matcher->matches('/units/7/book'));
        self::assertFalse($matcher->matches('/units/7/health'));
        self::assertTrue($matcher->matches('/units//health'), 'an empty value is covered and never excluded');
        self::assertFalse($matcher->matches('/units'));
    }

    /**
     * The four middlewares ask the same matcher, so the path a route declares scopes each of them.
     */
    #[DataProvider('scopes')]
    public function testEveryMiddlewareCoversTheScopeAsARouteDeclaresIt(string $declared, string $inside, string $outside): void
    {
        $psr = new Psr17Factory();
        $scope = new PathMatcher(onlyPrefixes: [$declared]);
        $hits = new InMemoryRateLimitStore();
        $ran = [];

        $csrf = new CsrfMiddleware(new InMemoryCsrfTokenStore(), $psr, matcher: $scope);
        self::assertSame(403, $this->send($csrf, 'POST', $inside, $ran)->getStatusCode());
        self::assertSame([], $ran, 'a request with no token does not reach the handler');
        self::assertSame(200, $this->send($csrf, 'POST', $outside, $ran)->getStatusCode());
        self::assertSame([$outside], $ran, 'control: a path out of the scope does');

        $this->send(new OpaqueSessionMiddleware(matcher: $scope), 'GET', $inside, $ran, $seen);
        self::assertIsString($seen?->getAttribute('milpa.session_id'));
        $this->send(new OpaqueSessionMiddleware(matcher: $scope), 'GET', $outside, $ran, $seen);
        self::assertNull($seen?->getAttribute('milpa.session_id'));

        $hardened = new SessionHardeningMiddleware(new SessionCookiePolicy(), matcher: $scope);
        self::assertSame('no-store, private', $this->send($hardened, 'GET', $inside, $ran, $seen, 's1')->getHeaderLine('Cache-Control'));
        self::assertSame('', $this->send($hardened, 'GET', $outside, $ran, $seen, 's1')->getHeaderLine('Cache-Control'));

        $limit = new RateLimitMiddleware($hits, $psr, limit: 1, windowSeconds: 60, matcher: $scope);
        self::assertSame('1', $this->send($limit, 'GET', $inside, $ran)->getHeaderLine('X-RateLimit-Limit'));
        self::assertSame(1, $hits->totalHits());
        self::assertSame('', $this->send($limit, 'GET', $outside, $ran)->getHeaderLine('X-RateLimit-Limit'));
        self::assertSame(1, $hits->totalHits());
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function scopes(): iterable
    {
        yield 'with a last slash' => ['/rentals/book/', '/rentals/book', '/rentals/books'];
        yield 'with a placeholder' => ['/units/{unit}/book', '/units/7/book', '/units/health'];
        yield 'with a placeholder and an empty value' => ['/units/{unit}/book', '/units//book', '/units'];
    }

    /**
     * @param list<string> $ran the paths that reached the handler
     */
    private function send(MiddlewareInterface $middleware, string $method, string $path, array &$ran, ?ServerRequestInterface &$seen = null, ?string $session = null): ResponseInterface
    {
        $request = new ServerRequest($method, $path);
        $handler = new class ($ran, $seen) implements RequestHandlerInterface {
            /** @param list<string> $ran */
            public function __construct(private array &$ran, private ?ServerRequestInterface &$seen)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->seen = $request;
                $this->ran[] = $request->getUri()->getPath();

                return new Response(200, [], 'ok');
            }
        };

        return $middleware->process($session === null ? $request : $request->withAttribute('milpa.session_id', $session), $handler);
    }
}
