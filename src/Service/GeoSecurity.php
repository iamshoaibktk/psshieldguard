<?php

declare(strict_types=1);

namespace Psshieldguard\Service;

use Cache;
use GeoIp2\Database\Reader;
use Throwable;

class GeoSecurity
{
    /** @var array<string, string|null> */
    private static array $runtimeCache = [];

    private static ?Reader $reader = null;

    private static string $readerPath = '';

    /**
     * @param array<string, mixed> $server
     * @param array<string, mixed> $config
     */
    public function resolveCountryIso(array $server, string $ipAddress, array $config = []): ?string
    {
        $lookupMode = strtolower((string) ($config['geo_lookup_mode'] ?? 'auto'));
        $dbPath = trim((string) ($config['geoip_database_path'] ?? ''));
        $trustHeaders = !empty($config['geo_trust_headers']);

        $runtimeKey = md5($ipAddress . '|' . $lookupMode . '|' . $dbPath . '|' . ($trustHeaders ? '1' : '0'));
        if (array_key_exists($runtimeKey, self::$runtimeCache)) {
            return self::$runtimeCache[$runtimeKey];
        }

        $cacheKey = 'psshieldguard_geo_' . $runtimeKey;
        if (Cache::isStored($cacheKey)) {
            $value = Cache::retrieve($cacheKey);

            $country = is_string($value) && $value !== '' ? $value : null;
            self::$runtimeCache[$runtimeKey] = $country;

            return $country;
        }

        $country = null;
        if (in_array($lookupMode, ['auto', 'header'], true)) {
            $country = $this->resolveFromHeaders($server, $trustHeaders);
        }

        if ($country === null && in_array($lookupMode, ['auto', 'maxmind'], true)) {
            $country = $this->resolveFromMaxMindDb($ipAddress, $dbPath);
        }

        $country = $this->sanitizeCountryCode($country);

        Cache::store($cacheKey, $country ?? '');
        self::$runtimeCache[$runtimeKey] = $country;

        return $country;
    }

    /**
     * @param string[] $list
     *
     * @return array{action: string, penalty: float, reason: string}
     */
    public function evaluate(?string $countryIso, string $mode, array $list): array
    {
        $mode = strtolower(trim($mode));
        if ($mode === 'off' || empty($list) || $countryIso === null) {
            return ['action' => 'allow', 'penalty' => 0.0, 'reason' => 'geo_off'];
        }

        $normalized = [];
        foreach ($list as $country) {
            $key = strtoupper(trim($country));
            if ($key !== '') {
                $normalized[] = $key;
            }
        }

        $inList = in_array(strtoupper($countryIso), $normalized, true);

        if ($mode === 'allow' && !$inList) {
            return ['action' => 'block', 'penalty' => 45.0, 'reason' => 'geo_allowlist_block'];
        }

        if ($mode === 'block' && $inList) {
            return ['action' => 'block', 'penalty' => 35.0, 'reason' => 'geo_blocklist_block'];
        }

        if ($mode === 'throttle' && $inList) {
            return ['action' => 'throttle', 'penalty' => 12.0, 'reason' => 'geo_throttle'];
        }

        return ['action' => 'allow', 'penalty' => 0.0, 'reason' => 'geo_allow'];
    }

    /** @param array<string, mixed> $server */
    private function resolveFromHeaders(array $server, bool $trustHeaders): ?string
    {
        if (!$trustHeaders) {
            return null;
        }

        if (!empty($server['HTTP_CF_IPCOUNTRY'])) {
            return (string) $server['HTTP_CF_IPCOUNTRY'];
        }

        if (!empty($server['GEOIP_COUNTRY_CODE'])) {
            return (string) $server['GEOIP_COUNTRY_CODE'];
        }

        if (!empty($server['HTTP_X_COUNTRY_CODE'])) {
            return (string) $server['HTTP_X_COUNTRY_CODE'];
        }

        return null;
    }

    private function resolveFromMaxMindDb(string $ipAddress, string $customPath): ?string
    {
        if (!$this->isLookupCandidateIp($ipAddress)) {
            return null;
        }

        if (!class_exists(Reader::class)) {
            return null;
        }

        $dbPath = $this->resolveGeoDatabasePath($customPath);
        if ($dbPath === '' || !is_file($dbPath) || !is_readable($dbPath)) {
            return null;
        }

        try {
            $reader = $this->getReader($dbPath);
            $result = $reader->country($ipAddress);

            return isset($result->country->isoCode) ? (string) $result->country->isoCode : null;
        } catch (Throwable $e) {
            unset($e);

            return null;
        }
    }

    private function getReader(string $dbPath): Reader
    {
        if (self::$reader !== null && self::$readerPath === $dbPath) {
            return self::$reader;
        }

        self::$reader = new Reader($dbPath);
        self::$readerPath = $dbPath;

        return self::$reader;
    }

    private function resolveGeoDatabasePath(string $customPath): string
    {
        $candidates = [];
        if ($customPath !== '') {
            $candidates[] = $customPath;
        }

        $candidates[] = _PS_ROOT_DIR_ . '/var/geoip/GeoLite2-Country.mmdb';
        $candidates[] = _PS_ROOT_DIR_ . '/app/Resources/geoip/GeoLite2-Country.mmdb';
        $candidates[] = _PS_ROOT_DIR_ . '/app/Resources/geoip/GeoIP2-Country.mmdb';
        $candidates[] = _PS_ROOT_DIR_ . '/GeoLite2-Country.mmdb';

        foreach ($candidates as $candidate) {
            if ($candidate !== '' && is_file($candidate)) {
                return $candidate;
            }
        }

        return '';
    }

    private function sanitizeCountryCode(?string $country): ?string
    {
        if ($country === null) {
            return null;
        }

        $code = strtoupper(substr(trim($country), 0, 2));

        return preg_match('/^[A-Z]{2}$/', $code) === 1 ? $code : null;
    }

    private function isLookupCandidateIp(string $ipAddress): bool
    {
        return filter_var($ipAddress, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }
}
