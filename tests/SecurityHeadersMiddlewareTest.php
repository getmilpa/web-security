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

use Milpa\WebSecurity\ContentSecurityPolicy;
use Milpa\WebSecurity\CspOriginRequest;
use Milpa\WebSecurity\DeniedCspOrigin;
use Milpa\WebSecurity\PathMatcher;
use Milpa\WebSecurity\SecurityHeadersMiddleware;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class SecurityHeadersMiddlewareTest extends TestCase
{
    public function testStrictDefaultsAreDeterministicAndCacheSafe(): void
    {
        $policy = ContentSecurityPolicy::strict();

        self::assertFalse($policy->allowsUnsafe());
        self::assertFalse($policy->hasDynamicNonce());
        self::assertSame(["'self'"], $policy->sources('script-src'));
        self::assertSame([], $policy->sources('worker-src'));
        self::assertArrayHasKey('default-src', $policy->directives());
        self::assertSame(
            "base-uri 'self'; connect-src 'self'; default-src 'self'; font-src 'self'; form-action 'self'; "
            . "frame-ancestors 'none'; img-src 'self'; object-src 'none'; script-src 'self'; style-src 'self'",
            $policy->toHeaderValue(),
        );

        $middleware = new SecurityHeadersMiddleware();
        $handler = $this->cacheableHandler();

        $httpResponse = $middleware->process(new ServerRequest('GET', 'http://example.test/posts/1'), $handler);
        self::assertSame($policy->toHeaderValue(), $httpResponse->getHeaderLine('Content-Security-Policy'));
        self::assertSame('', $httpResponse->getHeaderLine('Content-Security-Policy-Report-Only'));
        self::assertSame('nosniff', $httpResponse->getHeaderLine('X-Content-Type-Options'));
        self::assertSame('strict-origin-when-cross-origin', $httpResponse->getHeaderLine('Referrer-Policy'));
        self::assertSame('DENY', $httpResponse->getHeaderLine('X-Frame-Options'));
        self::assertSame('camera=(), microphone=(), geolocation=()', $httpResponse->getHeaderLine('Permissions-Policy'));
        self::assertSame('', $httpResponse->getHeaderLine('Strict-Transport-Security'));
        self::assertSame('', $httpResponse->getHeaderLine('Set-Cookie'));
        self::assertSame('public, max-age=300', $httpResponse->getHeaderLine('Cache-Control'));
        self::assertSame('"abc123"', $httpResponse->getHeaderLine('ETag'));

        $httpsResponse = $middleware->process(new ServerRequest('GET', 'https://example.test/posts/1'), $handler);
        self::assertSame('max-age=31536000; includeSubDomains', $httpsResponse->getHeaderLine('Strict-Transport-Security'));
    }

    public function testReportOnlyPreloadForceHstsAndMatcherScoping(): void
    {
        $middleware = new SecurityHeadersMiddleware(
            csp: ContentSecurityPolicy::strict(),
            reportOnly: true,
            referrerPolicy: '',
            frameOptions: null,
            permissionsPolicy: '',
            hstsMaxAge: 63072000,
            hstsIncludeSubDomains: true,
            hstsPreload: true,
            forceHsts: true,
            matcher: new PathMatcher(onlyPrefixes: ['/app'], excludePaths: ['/app/raw']),
        );

        $handler = $this->cacheableHandler();

        $skipped = $middleware->process(new ServerRequest('GET', 'https://example.test/ping'), $handler);
        self::assertSame('', $skipped->getHeaderLine('Content-Security-Policy-Report-Only'));
        self::assertSame('', $skipped->getHeaderLine('X-Content-Type-Options'));

        $excluded = $middleware->process(new ServerRequest('GET', 'https://example.test/app/raw'), $handler);
        self::assertSame('', $excluded->getHeaderLine('Content-Security-Policy-Report-Only'));

        $matched = $middleware->process(new ServerRequest('GET', 'http://example.test/app/home'), $handler);
        self::assertNotSame('', $matched->getHeaderLine('Content-Security-Policy-Report-Only'));
        self::assertSame('', $matched->getHeaderLine('Content-Security-Policy'));
        self::assertSame('', $matched->getHeaderLine('Referrer-Policy'));
        self::assertSame('', $matched->getHeaderLine('X-Frame-Options'));
        self::assertSame('', $matched->getHeaderLine('Permissions-Policy'));
        self::assertSame('max-age=63072000; includeSubDomains; preload', $matched->getHeaderLine('Strict-Transport-Security'));

        $disabled = new SecurityHeadersMiddleware(enabled: false);
        $untouched = $disabled->process(new ServerRequest('GET', 'https://example.test/app/home'), $handler);
        self::assertSame('', $untouched->getHeaderLine('Content-Security-Policy'));
    }

    public function testPolicyMutationAndSafetyDetectors(): void
    {
        $policy = ContentSecurityPolicy::strict()
            ->withDirective('img-src', ['https://cdn.example.test', "'self'"])
            ->withAddedSources('object-src', 'https://embed.example.test')
            ->withAddedSources('frame-ancestors', "'none'");

        self::assertSame(["'self'", 'https://cdn.example.test'], $policy->sources('img-src'));
        self::assertSame(['https://embed.example.test'], $policy->sources('object-src'));
        self::assertSame(["'none'"], $policy->sources('frame-ancestors'));
        self::assertFalse($policy->allowsUnsafe());
        self::assertFalse($policy->hasDynamicNonce());

        self::assertTrue($policy->withAddedSources('script-src', "'unsafe-inline'")->allowsUnsafe());
        self::assertTrue($policy->withAddedSources('script-src', "'unsafe-eval'")->allowsUnsafe());
        self::assertTrue($policy->withAddedSources('img-src', '*')->allowsUnsafe());
        self::assertTrue($policy->withAddedSources('script-src', "'nonce-abc123'")->hasDynamicNonce());
    }

    public function testCompositionIsStrictlyCommutativeAcrossAll24PermutationsAndRespectsHouseCeiling(): void
    {
        $baseline = ContentSecurityPolicy::strict();
        $ceiling = $baseline
            ->withAddedSources('img-src', 'https://cdn.example.test', 'https://media.example.test')
            ->withAddedSources('connect-src', 'https://api.example.test')
            ->withAddedSources('script-src', "'unsafe-inline'");

        $requests = [
            new CspOriginRequest('seo', ['img-src' => ['https://cdn.example.test']]),
            new CspOriginRequest('media', ['img-src' => ['https://media.example.test', 'https://rogue.example.test']]),
            new CspOriginRequest('comments', [
                'connect-src' => ['https://api.example.test'],
                'script-src' => ["'unsafe-inline'", "'nonce-fixed'"],
            ]),
            new CspOriginRequest('embeds', ['object-src' => ["'none'"]]),
        ];

        $reference = ContentSecurityPolicy::compose($baseline, $ceiling, ...$requests);
        self::assertFalse($reference->isClean());
        self::assertSame(
            ["'self'", 'https://cdn.example.test', 'https://media.example.test'],
            $reference->policy->sources('img-src'),
        );
        self::assertSame(["'self'", 'https://api.example.test'], $reference->policy->sources('connect-src'));
        self::assertSame(["'self'"], $reference->policy->sources('script-src'));
        self::assertSame(["'none'"], $reference->policy->sources('object-src'));
        self::assertFalse($reference->policy->allowsUnsafe());
        self::assertFalse($reference->policy->hasDynamicNonce());

        self::assertCount(3, $reference->denied);
        self::assertSame([
            ['comments', 'script-src', "'nonce-fixed'", 'unsafe_token_forbidden'],
            ['comments', 'script-src', "'unsafe-inline'", 'unsafe_token_forbidden'],
            ['media', 'img-src', 'https://rogue.example.test', 'outside_house_ceiling'],
        ], array_map(
            static fn (DeniedCspOrigin $d): array => [$d->extension, $d->directive, $d->source, $d->reason],
            $reference->denied,
        ));

        $permutations = self::permutations($requests);
        self::assertCount(24, $permutations);
        foreach ($permutations as $ordered) {
            $result = ContentSecurityPolicy::compose($baseline, $ceiling, ...$ordered);
            self::assertSame($reference->policy->toHeaderValue(), $result->policy->toHeaderValue());
            self::assertEquals($reference->denied, $result->denied);
        }
    }

    public function testComposeStrictSucceedsWhenCleanAndThrowsWhenAnyOriginIsDenied(): void
    {
        $baseline = ContentSecurityPolicy::strict();
        $ceiling = $baseline->withAddedSources('img-src', 'https://cdn.example.test');

        $clean = ContentSecurityPolicy::composeStrict(
            $baseline,
            $ceiling,
            new CspOriginRequest('seo', ['img-src' => ['https://cdn.example.test']]),
        );
        self::assertSame(["'self'", 'https://cdn.example.test'], $clean->sources('img-src'));

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage('rogue:script-src=https://evil.example.test (outside_house_ceiling)');
        ContentSecurityPolicy::composeStrict(
            $baseline,
            $ceiling,
            new CspOriginRequest('rogue', ['script-src' => ['https://evil.example.test']]),
        );
    }

    public function testRejectsMalformedDirectivesSourcesExtensionsAndHeaderInjection(): void
    {
        $invalidCalls = [
            static fn () => new ContentSecurityPolicy([]),
            static fn () => new ContentSecurityPolicy(['bad directive' => ["'self'"]]),
            static fn () => new ContentSecurityPolicy(["default-src\n" => ["'self'"]]),
            static fn () => new ContentSecurityPolicy(['default-src' => []]),
            static fn () => new ContentSecurityPolicy(['default-src' => ["'self'; script-src *"]]),
            static fn () => new ContentSecurityPolicy(['default-src' => ["'self'\x00"]]),
            static fn () => new ContentSecurityPolicy(['default-src' => ["'self'\r\n"]]),
            static fn () => new ContentSecurityPolicy(['default-src' => ["'none'", "'self'"]]),
            static fn () => new CspOriginRequest('', ['img-src' => ["'self'"]]),
            static fn () => new CspOriginRequest("bad\next", ['img-src' => ["'self'"]]),
            static fn () => new CspOriginRequest("ext\x00", ['img-src' => ["'self'"]]),
            static fn () => new SecurityHeadersMiddleware(referrerPolicy: "no-referrer\r\nX-Injected: 1"),
            static fn () => new SecurityHeadersMiddleware(frameOptions: "DENY\nX-Injected: 1"),
            static fn () => new SecurityHeadersMiddleware(permissionsPolicy: "camera=()\x00"),
            static fn () => new SecurityHeadersMiddleware(hstsMaxAge: -1),
        ];

        foreach ($invalidCalls as $index => $call) {
            try {
                $call();
                self::fail('Expected InvalidArgumentException for invalid case #' . $index);
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    private function cacheableHandler(): RequestHandlerInterface
    {
        return new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Response(
                    200,
                    [
                        'Content-Type' => 'text/html; charset=utf-8',
                        'Cache-Control' => 'public, max-age=300',
                        'ETag' => '"abc123"',
                    ],
                    '<!doctype html><html><body>ok</body></html>',
                );
            }
        };
    }

    /**
     * @template T
     *
     * @param list<T> $items
     *
     * @return list<list<T>>
     */
    private static function permutations(array $items): array
    {
        if (\count($items) <= 1) {
            return [$items];
        }

        $result = [];
        foreach ($items as $index => $item) {
            $rest = $items;
            array_splice($rest, $index, 1);
            foreach (self::permutations($rest) as $perm) {
                $result[] = [$item, ...$perm];
            }
        }

        return $result;
    }
}
