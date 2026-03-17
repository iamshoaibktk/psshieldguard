<?php
/**
 * Attack signature and honeypot scanner.
 *
 * @author    Prestashopai
 * @copyright 2026 Prestashopai
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License (AFL 3.0)
 */

declare(strict_types=1);

namespace Psshieldguard\Service;

if (!defined('_PS_VERSION_')) {
    exit;
}

class AttackPatternScanner
{
    /** @var array<string, string> */
    private array $patterns = [
        'path_traversal' => '/\.\.\//i',
        'union_select' => '/union\s+select/i',
        'xss_script' => '/<\s*script/i',
        'dotenv_probe' => '/\.env/i',
        'wp_admin_probe' => '/wp-admin/i',
        'git_probe' => '/\.git\/config/i',
        'php_wrapper' => '/php:\/\//i',
        'sql_comment' => '/(\%27)|(")|(--)/i',
    ];

    /** @var string[] */
    private array $honeypotPaths = [
        '/.env',
        '/.git/config',
        '/admin-test',
    ];

    /**
     * @return array{matches: string[], honeypot: bool, score: float}
     */
    public function scan(string $uri, string $queryString): array
    {
        $target = strtolower($uri . '?' . $queryString);
        $matches = [];
        $score = 0.0;

        foreach ($this->patterns as $key => $regex) {
            if (preg_match($regex, $target) === 1) {
                $matches[] = $key;
                $score += 18;
            }
        }

        $path = strtolower(parse_url($uri, PHP_URL_PATH) ?: $uri);
        $honeypot = in_array($path, $this->honeypotPaths, true);
        if ($honeypot) {
            $score += 60;
        }

        return [
            'matches' => $matches,
            'honeypot' => $honeypot,
            'score' => $score,
        ];
    }
}
