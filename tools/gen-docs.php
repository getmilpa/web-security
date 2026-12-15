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

/**
 * Generates the static API reference site for milpa/web-security.
 *
 * Usage: php tools/gen-docs.php --out <dir> [--css-base <url>] [--version <v>]
 */

require dirname(__DIR__) . '/vendor/autoload.php';

$opts = getopt('', ['out:', 'css-base:', 'version:']);
$out = is_string($opts['out'] ?? null) ? $opts['out'] : 'build/docs';
$cssBase = is_string($opts['css-base'] ?? null) ? $opts['css-base'] : 'https://cdn.jsdelivr.net/npm/@milpa/design@0.8.0';

$version = is_string($opts['version'] ?? null) ? $opts['version'] : null;
if ($version === null) {
    $manifest = dirname(__DIR__) . '/.github/.release-please-manifest.json';
    $data = is_file($manifest) ? json_decode((string) file_get_contents($manifest), true) : null;
    $version = is_array($data) && is_string($data['.'] ?? null) ? $data['.'] : 'dev';
}

$config = new Milpa\Docs\SiteConfig(
    brand: 'Milpa Web Security',
    nsPrefix: 'Milpa\\WebSecurity\\',
    installCommand: 'composer require milpa/web-security',
    repoUrl: 'https://github.com/getmilpa/web-security',
    pagesUrl: 'https://getmilpa.github.io/web-security/',
    heroParagraph: 'Opt-in composable <strong>PSR-15 web security middlewares</strong>: synchronizer-token '
        . '<strong>CSRF</strong>, hardened <strong>session cookies</strong>, and injected-store '
        . '<strong>rate limiting</strong> with zero cookies or state on unopted routes.',
    utmContent: 'web-security',
);

$count = (new Milpa\Docs\SiteGenerator(dirname(__DIR__) . '/src', $out, $cssBase, $version, $config))->generate();

echo "generated {$count} page(s) to {$out} (v{$version}, css-base: {$cssBase})\n";
exit(0);
