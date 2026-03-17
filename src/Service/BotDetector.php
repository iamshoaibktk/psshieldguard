<?php
/**
 * Bot and scraper behavior detector.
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

class BotDetector
{
    /** @var array<string, int> */
    private array $agentSignatures = [
        'curl' => 20,
        'python-requests' => 25,
        'python urllib' => 20,
        'aiohttp' => 20,
        'wget' => 20,
        'scrapy' => 20,
        'httpclient' => 15,
        'java/' => 15,
        'go-http-client' => 20,
        'okhttp' => 15,
        'sqlmap' => 40,
        'nikto' => 40,
        'nmap' => 35,
        'masscan' => 35,
        'libwww-perl' => 20,
        'headless' => 20,
        'phantomjs' => 20,
    ];

    /**
     * @param array<string, mixed> $server
     *
     * @return array{is_bot: bool, score: float, reasons: string[]}
     */
    public function detect(string $userAgent, array $server): array
    {
        $ua = strtolower(trim($userAgent));
        $score = 0.0;
        $reasons = [];

        if ($ua === '') {
            $score += 15;
            $reasons[] = 'empty_user_agent';
        }

        foreach ($this->agentSignatures as $signature => $signatureScore) {
            if ($ua !== '' && strpos($ua, $signature) !== false) {
                $score += $signatureScore;
                $reasons[] = 'ua:' . $signature;
            }
        }

        if (empty($server['HTTP_ACCEPT'])) {
            $score += 4;
            $reasons[] = 'missing_accept';
        }

        if (empty($server['HTTP_ACCEPT_LANGUAGE'])) {
            $score += 3;
            $reasons[] = 'missing_accept_language';
        }

        if (!empty($server['REQUEST_METHOD']) && strtoupper((string) $server['REQUEST_METHOD']) === 'HEAD') {
            $score += 5;
            $reasons[] = 'head_method_burst';
        }

        if ($this->looksLikeBrowser($ua)
            && empty($server['HTTP_SEC_FETCH_SITE'])
            && empty($server['HTTP_SEC_FETCH_MODE'])
        ) {
            $score += 5;
            $reasons[] = 'browser_without_fetch_headers';
        }

        return [
            'is_bot' => $score >= 20,
            'score' => $score,
            'reasons' => $reasons,
        ];
    }

    private function looksLikeBrowser(string $ua): bool
    {
        if ($ua === '') {
            return false;
        }

        return strpos($ua, 'mozilla') !== false || strpos($ua, 'chrome') !== false || strpos($ua, 'safari') !== false;
    }
}
