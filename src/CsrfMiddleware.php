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
 * Opt-in PSR-15 synchronizer-token CSRF protection middleware.
 *
 * Unopted routes (excluded by {@see PathMatcher}) and disabled instances pass through with zero store
 * access and zero cookies. Unsafe HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) fail closed with `403`
 * unless the caller presents the constant-time matching token for its active session.
 */
final readonly class CsrfMiddleware implements MiddlewareInterface
{
    /** Request attribute exposing the active CSRF token to opted-in form renderers. */
    public const TOKEN_ATTRIBUTE = 'milpa.csrf_token';

    /** @var list<string> */
    private const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS'];

    public function __construct(
        private CsrfTokenStoreInterface $store,
        private ResponseFactoryInterface $responseFactory,
        private string $sessionAttribute = 'milpa.session_id',
        private string $headerName = 'X-CSRF-Token',
        private string $fieldName = '_csrf',
        private ?PathMatcher $matcher = null,
        private bool $enabled = true,
    ) {
    }

    /**
     * Enforces synchronizer-token CSRF checks on unsafe opted-in requests and attaches tokens on safe stateful routes.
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

        $rawSession = $request->getAttribute($this->sessionAttribute);
        $sessionId = \is_string($rawSession) && trim($rawSession) !== '' ? trim($rawSession) : null;
        $method = strtoupper($request->getMethod());

        if (\in_array($method, self::SAFE_METHODS, true)) {
            if ($sessionId === null) {
                return $handler->handle($request);
            }
            $token = $this->store->get($sessionId) ?? $this->store->rotate($sessionId);

            return $handler->handle($request->withAttribute(self::TOKEN_ATTRIBUTE, $token));
        }

        if ($sessionId === null) {
            return $this->forbidden('csrf_missing_session', 'CSRF verification failed: no active session.');
        }

        $expected = $this->store->get($sessionId);
        $provided = $this->extractToken($request);

        if ($expected === null || $provided === null || !hash_equals($expected, $provided)) {
            return $this->forbidden('csrf_token_mismatch', 'CSRF verification failed: invalid or missing token.');
        }

        return $handler->handle($request->withAttribute(self::TOKEN_ATTRIBUTE, $expected));
    }

    /**
     * Extracts the client-submitted CSRF token from the configured header or parsed form body.
     */
    private function extractToken(ServerRequestInterface $request): ?string
    {
        $header = trim($request->getHeaderLine($this->headerName));
        if ($header !== '') {
            return $header;
        }

        $body = $request->getParsedBody();
        if (\is_array($body) && \is_string($body[$this->fieldName] ?? null)) {
            $field = trim($body[$this->fieldName]);

            return $field !== '' ? $field : null;
        }

        return null;
    }

    /**
     * Builds a deterministic 403 JSON refusal response without leaking the expected token.
     */
    private function forbidden(string $code, string $message): ResponseInterface
    {
        $response = $this->responseFactory->createResponse(403)
            ->withHeader('Content-Type', 'application/json')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write(json_encode([
            'ok' => false,
            'error' => $code,
            'message' => $message,
        ], \JSON_THROW_ON_ERROR));

        return $response;
    }
}
