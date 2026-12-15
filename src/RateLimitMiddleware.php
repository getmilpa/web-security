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

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Opt-in PSR-15 rate limiting middleware backed by an injected {@see RateLimitStoreInterface}.
 *
 * Fails closed with `429 Too Many Requests` (`Retry-After`, `X-RateLimit-*`) once a caller exceeds `$limit`
 * hits inside `$windowSeconds`, and never touches the store for disabled or unopted paths.
 */
final readonly class RateLimitMiddleware implements MiddlewareInterface
{
    /** @var (\Closure(ServerRequestInterface): string)|null */
    private ?\Closure $keyResolver;

    /** @var (\Closure(): int)|null */
    private ?\Closure $clock;

    /**
     * @param (callable(ServerRequestInterface): string)|null $keyResolver derives the bucket key (defaults to client IP + path)
     * @param (callable(): int)|null                          $clock       optional deterministic clock returning UTC epoch seconds
     */
    public function __construct(
        private RateLimitStoreInterface $store,
        private ResponseFactoryInterface $responseFactory,
        private int $limit,
        private int $windowSeconds,
        ?callable $keyResolver = null,
        private ?PathMatcher $matcher = null,
        ?callable $clock = null,
        private bool $enabled = true,
    ) {
        if ($limit < 1) {
            throw new \InvalidArgumentException('Rate limit must be >= 1.');
        }
        if ($windowSeconds < 1) {
            throw new \InvalidArgumentException('Rate limit windowSeconds must be >= 1.');
        }
        $this->keyResolver = $keyResolver === null ? null : \Closure::fromCallable($keyResolver);
        $this->clock = $clock === null ? null : \Closure::fromCallable($clock);
    }

    /**
     * Checks and increments the caller's bucket, refusing excess requests with HTTP 429.
     */
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (!$this->enabled) {
            return $handler->handle($request);
        }

        $path = $request->getUri()->getPath();
        if ($this->matcher !== null && !$this->matcher->matches($path)) {
            return $handler->handle($request);
        }

        $now = $this->clock !== null ? ($this->clock)() : time();
        $key = $this->keyResolver !== null
            ? ($this->keyResolver)($request)
            : $this->defaultKey($request, $path);

        $state = $this->store->hit($key, $this->windowSeconds, $now);
        $remaining = max(0, $this->limit - $state->count);

        if ($state->count > $this->limit) {
            $retryAfter = max(1, $state->resetAt - $now);
            $response = $this->responseFactory->createResponse(429)
                ->withHeader('Content-Type', 'application/json')
                ->withHeader('Retry-After', (string) $retryAfter)
                ->withHeader('X-RateLimit-Limit', (string) $this->limit)
                ->withHeader('X-RateLimit-Remaining', '0')
                ->withHeader('X-RateLimit-Reset', (string) $state->resetAt);
            $response->getBody()->write(json_encode([
                'ok' => false,
                'error' => 'rate_limit_exceeded',
                'retry_after' => $retryAfter,
            ], \JSON_THROW_ON_ERROR));

            return $response;
        }

        return $handler->handle($request)
            ->withHeader('X-RateLimit-Limit', (string) $this->limit)
            ->withHeader('X-RateLimit-Remaining', (string) $remaining)
            ->withHeader('X-RateLimit-Reset', (string) $state->resetAt);
    }

    /**
     * Derives a default bucket key from `REMOTE_ADDR` and request path without trusting spoofable forwarded headers.
     */
    private function defaultKey(ServerRequestInterface $request, string $path): string
    {
        $server = $request->getServerParams();
        $ip = \is_string($server['REMOTE_ADDR'] ?? null) && $server['REMOTE_ADDR'] !== ''
            ? $server['REMOTE_ADDR']
            : 'unknown';

        return $ip . ':' . $path;
    }
}
