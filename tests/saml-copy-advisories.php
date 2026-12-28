<?php
// Asks Packagist whether a published advisory covers the php-saml version copied into src/Core/Saml2.
$version = json_decode(file_get_contents(dirname(__DIR__) . '/src/Core/Saml2/version.json'), true)['php-saml']['version'];
if (isset($argv[1])) {
    $version = $argv[1];
}
$context = stream_context_create(['http' => ['user_agent' => 'Portero SSO CI (support@facilo.es)', 'timeout' => 30]]);
$reply = file_get_contents('https://packagist.org/api/security-advisories/?packages[]=onelogin/php-saml', false, $context);
$advisories = json_decode((string) $reply, true)['advisories']['onelogin/php-saml'] ?? null;
if (!is_array($advisories) || $advisories === []) {
    fwrite(STDERR, "No list from Packagist, so nothing was checked.\n");
    exit(1);
}
$covers = function (string $range) use ($version): bool {
    foreach (explode('|', $range) as $either) {
        $parts = array_filter(preg_split('/[\s,]+/', trim($either)));
        $met = array_filter($parts, fn($part) => preg_match('/^(>=|<=|>|<|=|!=)?v?(\d.*)$/', $part, $m) !== 1 || version_compare($version, $m[2], $m[1] ?: '='));
        if ($parts !== [] && count($met) === count($parts)) {
            return true;
        }
    }
    return false;
};
$found = array_filter($advisories, fn($advisory) => $covers($advisory['affectedVersions']));
foreach ($found as $advisory) {
    echo "{$advisory['title']} ({$advisory['affectedVersions']}) {$advisory['link']}\n";
}
echo 'php-saml ', $version, ': ', count($advisories), ' advisories checked, ', count($found), " cover it.\n";
exit($found === [] ? 0 : 1);
