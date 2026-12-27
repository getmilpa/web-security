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

use Milpa\WebSecurity\SessionCookiePolicy;
use Milpa\WebSecurity\SessionHardeningMiddleware;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Several clients drop a `Secure` cookie that arrives over plain http, so a form served on this machine lost its
 * session and its POST was refused. The exemption is asked for, and reaches loopback over http alone.
 */
final class LoopbackCookieTest extends TestCase
{
    private const string HARDENED = 'form=abc123; Path=/; Secure; HttpOnly; SameSite=Lax';

    /** @return iterable<string, array{string, bool}> an origin, and whether a policy that opted in drops `Secure` there */
    public static function origins(): iterable
    {
        yield 'IPv4 loopback' => ['http://127.0.0.1', true];
        yield 'IPv4 loopback with a port' => ['http://127.0.0.1:8000/contacts', true];
        yield 'localhost' => ['http://localhost:8000/contacts', true];
        yield 'localhost in capitals' => ['HTTP://LocalHost', true];
        yield 'IPv6 loopback' => ['http://[::1]:8000/contacts', true];
        yield 'localhost over https' => ['https://localhost', false];
        yield 'IPv4 loopback over https' => ['https://127.0.0.1:8443', false];
        yield 'a host of the network' => ['http://192.0.2.24', false];
        yield 'a public host' => ['http://example.com', false];
        yield 'a public host over https' => ['https://example.com', false];
        yield 'a name that begins like localhost' => ['http://localhost.example.com', false];
        yield 'a name that ends like localhost' => ['http://example.localhost', false];
        yield 'a name that begins like the address' => ['http://127.0.0.1.example.com', false];
        yield 'no host' => ['/contacts', false];
        yield 'loopback with a scheme nobody said' => ['//localhost/contacts', false];
    }

    #[DataProvider('origins')]
    public function testOnlyAPolicyThatOptedInDropsSecureAndOnlyOnLoopbackOverHttp(string $uri, bool $dropped): void
    {
        $request = (new Psr17Factory())->createServerRequest('GET', $uri);

        self::assertSame(self::HARDENED, (new SessionCookiePolicy('form'))->formatSetCookieForRequest('abc123', $request));

        $local = new SessionCookiePolicy('form', allowInsecureLoopback: true);
        self::assertSame(
            $dropped ? 'form=abc123; Path=/; HttpOnly; SameSite=Lax' : self::HARDENED,
            $local->formatSetCookieForRequest('abc123', $request),
        );
        self::assertSame(self::HARDENED, $local->formatSetCookie('abc123'), 'what is said without a request keeps Secure');
    }

    public function testAPolicyWithoutSecureSaysTheSameEverywhere(): void
    {
        $policy = new SessionCookiePolicy('form', secure: false, allowInsecureLoopback: true);
        foreach (['http://localhost', 'https://example.com'] as $uri) {
            self::assertSame(
                $policy->formatSetCookie('abc123'),
                $policy->formatSetCookieForRequest('abc123', (new Psr17Factory())->createServerRequest('GET', $uri)),
            );
        }
    }

    /** @param array{cookieName: string, sameSite?: 'None'} $needs */
    #[TestWith([['cookieName' => '__Host-form'], '__Host-'])]
    #[TestWith([['cookieName' => '__Secure-form'], '__Secure-'])]
    #[TestWith([['cookieName' => 'form', 'sameSite' => 'None'], 'SameSite=None'])]
    public function testACookieThatCannotGoWithoutSecureRefusesTheExemption(array $needs, string $named): void
    {
        self::assertStringContainsString('; Secure; ', (new SessionCookiePolicy(...$needs))->formatSetCookie('abc123'));

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($named);
        new SessionCookiePolicy(...$needs, allowInsecureLoopback: true);
    }

    #[TestWith(["bad\r\nvalue"])]
    #[TestWith(['bad; value'])]
    #[TestWith([''])]
    public function testAValueThatCouldForgeAnotherHeaderIsRefusedHereToo(string $value): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new SessionCookiePolicy('form', allowInsecureLoopback: true))
            ->formatSetCookieForRequest($value, (new Psr17Factory())->createServerRequest('GET', 'http://localhost'));
    }

    #[TestWith(['http://127.0.0.1:8000/contacts', true, false])]
    #[TestWith(['http://127.0.0.1:8000/contacts', false, true])]
    #[TestWith(['http://192.0.2.24/contacts', true, true])]
    #[TestWith(['https://example.com/contacts', true, true])]
    public function testTheMiddlewareAnswersForTheHostItWasAskedOn(string $uri, bool $optedIn, bool $secure): void
    {
        $factory = new Psr17Factory();
        $handler = new class ($factory) implements RequestHandlerInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse();
            }
        };
        $middleware = new SessionHardeningMiddleware(new SessionCookiePolicy('form', allowInsecureLoopback: $optedIn));

        $response = $middleware->process(
            $factory->createServerRequest('GET', $uri)->withAttribute('milpa.session_id', ' abc123 '),
            $handler,
        );

        self::assertSame([$secure ? self::HARDENED : 'form=abc123; Path=/; HttpOnly; SameSite=Lax'], $response->getHeader('Set-Cookie'));
        self::assertSame('no-store, private', $response->getHeaderLine('Cache-Control'));
    }
}
