<?php
/**
 * Client IP resolver with proxy-awareness support.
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

class ClientIpResolver
{
    /** @var string[] */
    private array $trustedProxies;

    /** @param string[] $trustedProxies */
    public function __construct(array $trustedProxies = [])
    {
        $this->trustedProxies = $trustedProxies;
    }

    /** @param array<string, mixed> $server */
    public function resolve(array $server): ?string
    {
        $remoteAddr = isset($server['REMOTE_ADDR']) ? trim((string) $server['REMOTE_ADDR']) : '';

        if (!empty($server['HTTP_CF_CONNECTING_IP'])) {
            $cloudflareIp = $this->firstValidIp((string) $server['HTTP_CF_CONNECTING_IP']);
            if ($cloudflareIp !== null) {
                return $cloudflareIp;
            }
        }

        if ($remoteAddr !== '' && $this->isTrustedProxy($remoteAddr) && !empty($server['HTTP_X_FORWARDED_FOR'])) {
            $forwardedIp = $this->firstValidIp((string) $server['HTTP_X_FORWARDED_FOR']);
            if ($forwardedIp !== null) {
                return $forwardedIp;
            }
        }

        if (!empty($server['HTTP_X_REAL_IP'])) {
            $realIp = $this->firstValidIp((string) $server['HTTP_X_REAL_IP']);
            if ($realIp !== null) {
                return $realIp;
            }
        }

        return $this->firstValidIp($remoteAddr);
    }

    private function isTrustedProxy(string $ip): bool
    {
        if ($ip === '' || empty($this->trustedProxies)) {
            return false;
        }

        return in_array($ip, $this->trustedProxies, true);
    }

    private function firstValidIp(string $rawValue): ?string
    {
        if ($rawValue === '') {
            return null;
        }

        $candidates = explode(',', $rawValue);
        foreach ($candidates as $candidate) {
            $ip = trim($candidate);
            if ($ip === '') {
                continue;
            }

            if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                return $ip;
            }
        }

        return null;
    }
}
