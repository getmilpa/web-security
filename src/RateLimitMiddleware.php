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
 *
 * The count belongs to the client address by default, so walking different URLs spends one budget and
 * leaves one bucket in the store. A store counts by key alone: give each limiter its own store.
 */
final readonly class RateLimitMiddleware implements MiddlewareInterface
{
    /** @var \Closure(ServerRequestInterface): string */
    private \Closure $keyResolver;

    /** @var (\Closure(): int)|null */
    private ?\Closure $clock;

    /**
     * @param (callable(ServerRequestInterface): string)|null $keyResolver derives the bucket key (defaults to {@see self::byIp()})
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
        $this->keyResolver = $keyResolver === null ? self::byIp() : \Closure::fromCallable($keyResolver);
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

        if ($this->matcher !== null && !$this->matcher->matches($request->getUri()->getPath())) {
            return $handler->handle($request);
        }

        $now = $this->clock !== null ? ($this->clock)() : time();
        $state = $this->store->hit(($this->keyResolver)($request), $this->windowSeconds, $now);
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
     * One count per client address, shared by every path the limiter covers. This is the default.
     *
     * Reads `REMOTE_ADDR` alone, because the client writes `X-Forwarded-For` and `Forwarded`. Behind a proxy,
     * resolve the real address before this layer or pass a resolver that trusts only that proxy.
     *
     * @return \Closure(ServerRequestInterface): string
     */
    public static function byIp(): \Closure
    {
        return static function (ServerRequestInterface $request): string {
            $address = $request->getServerParams()['REMOTE_ADDR'] ?? null;

            return \is_string($address) && $address !== '' ? $address : 'unknown';
        };
    }

    /**
     * One count per client address and exact path. The client chooses the path, so walking different URLs
     * never reaches the limit and adds a bucket for each one. Use it only over a fixed set of paths.
     *
     * @return \Closure(ServerRequestInterface): string
     */
    public static function byIpAndPath(): \Closure
    {
        $byIp = self::byIp();

        return static fn (ServerRequestInterface $request): string => $byIp($request) . ':' . $request->getUri()->getPath();
    }
}
