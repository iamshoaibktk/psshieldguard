<?php

declare(strict_types=1);

namespace Psshieldguard\Service;

use Cache;

class GeoSecurity
{
    /** @param array<string, mixed> $server */
    public function resolveCountryIso(array $server, string $ipAddress): ?string
    {
        $cacheKey = 'psshieldguard_geo_' . md5($ipAddress);
        if (Cache::isStored($cacheKey)) {
            $value = Cache::retrieve($cacheKey);

            return is_string($value) && $value !== '' ? $value : null;
        }

        $country = null;
        if (!empty($server['HTTP_CF_IPCOUNTRY'])) {
            $country = strtoupper(substr((string) $server['HTTP_CF_IPCOUNTRY'], 0, 2));
        } elseif (!empty($server['GEOIP_COUNTRY_CODE'])) {
            $country = strtoupper(substr((string) $server['GEOIP_COUNTRY_CODE'], 0, 2));
        }

        if ($country !== null && preg_match('/^[A-Z]{2}$/', $country) !== 1) {
            $country = null;
        }

        Cache::store($cacheKey, $country ?? '');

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
}
