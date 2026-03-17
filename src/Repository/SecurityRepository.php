<?php
/**
 * Security data access layer for PS Shield Guard.
 *
 * @author    Prestashopai
 * @copyright 2026 Prestashopai
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License (AFL 3.0)
 */

declare(strict_types=1);

namespace Psshieldguard\Repository;

if (!defined('_PS_VERSION_')) {
    exit;
}

class SecurityRepository
{
    private \Db $db;

    public function __construct(\Db $db = null)
    {
        $this->db = $db ?? \Db::getInstance();
    }

    public function getIpRecord(int $shopId, string $ipAddress): ?array
    {
        $sql = 'SELECT * FROM `' . _DB_PREFIX_ . 'psshieldguard_ip` WHERE `id_shop` = ' . $shopId
            . ' AND `ip_address` = "' . pSQL($ipAddress) . '"';

        $row = $this->db->getRow($sql);

        return is_array($row) ? $row : null;
    }

    public function ensureIpRecord(
        int $shopId,
        string $ipAddress,
        string $now,
        float $bucketCapacity,
        ?string $countryIso,
        string $userAgent,
        string $uri
    ): array {
        $row = $this->getIpRecord($shopId, $ipAddress);
        if ($row !== null) {
            return $row;
        }

        $this->db->insert('psshieldguard_ip', [
            'id_shop' => $shopId,
            'ip_address' => pSQL($ipAddress),
            'total_requests' => 0,
            'blocked_requests' => 0,
            'window_hits' => 0,
            'window_started_at' => pSQL($now),
            'bucket_tokens' => $bucketCapacity,
            'bucket_updated_at' => pSQL($now),
            'last_request_at' => pSQL($now),
            'last_user_agent' => pSQL($userAgent),
            'last_url' => pSQL($uri),
            'country_iso' => $countryIso ? pSQL($countryIso) : null,
            'is_blocked' => 0,
            'block_level' => 0,
            'blocked_until' => null,
            'blocked_reason' => null,
            'is_manual' => 0,
            'is_whitelisted' => 0,
            'created_at' => pSQL($now),
            'updated_at' => pSQL($now),
        ], true);

        $row = $this->getIpRecord($shopId, $ipAddress);

        return is_array($row) ? $row : [];
    }

    public function updateIpRuntimeState(int $shopId, string $ipAddress, array $state): void
    {
        $this->db->update(
            'psshieldguard_ip',
            [
                'total_requests' => (int) ($state['total_requests'] ?? 0),
                'window_hits' => (int) ($state['window_hits'] ?? 0),
                'window_started_at' => pSQL((string) ($state['window_started_at'] ?? date('Y-m-d H:i:s'))),
                'bucket_tokens' => (float) ($state['bucket_tokens'] ?? 0),
                'bucket_updated_at' => pSQL((string) ($state['bucket_updated_at'] ?? date('Y-m-d H:i:s'))),
                'last_request_at' => pSQL((string) ($state['last_request_at'] ?? date('Y-m-d H:i:s'))),
                'last_user_agent' => pSQL((string) ($state['last_user_agent'] ?? '')),
                'last_url' => pSQL((string) ($state['last_url'] ?? '')),
                'country_iso' => !empty($state['country_iso']) ? pSQL((string) $state['country_iso']) : null,
                'updated_at' => pSQL((string) ($state['updated_at'] ?? date('Y-m-d H:i:s'))),
            ],
            '`id_shop` = ' . $shopId . ' AND `ip_address` = "' . pSQL($ipAddress) . '"',
            0,
            true
        );
    }

    public function setIpBlockStatus(
        int $shopId,
        string $ipAddress,
        bool $isBlocked,
        int $blockLevel,
        ?string $blockedUntil,
        string $reason,
        bool $isManual,
        string $now
    ): void {
        $this->db->update(
            'psshieldguard_ip',
            [
                'is_blocked' => $isBlocked ? 1 : 0,
                'block_level' => $blockLevel,
                'blocked_until' => $blockedUntil ? pSQL($blockedUntil) : null,
                'blocked_reason' => $reason !== '' ? pSQL($reason) : null,
                'is_manual' => $isManual ? 1 : 0,
                'updated_at' => pSQL($now),
            ],
            '`id_shop` = ' . $shopId . ' AND `ip_address` = "' . pSQL($ipAddress) . '"',
            0,
            true
        );
    }

    public function incrementBlockedRequests(int $shopId, string $ipAddress): void
    {
        $this->db->execute(
            'UPDATE `' . _DB_PREFIX_ . 'psshieldguard_ip`
             SET `blocked_requests` = `blocked_requests` + 1
             WHERE `id_shop` = ' . $shopId . ' AND `ip_address` = "' . pSQL($ipAddress) . '"'
        );
    }

    public function setWhitelistStatus(int $shopId, string $ipAddress, bool $isWhitelisted, string $now): void
    {
        if ($isWhitelisted) {
            $this->db->execute(
                'UPDATE `' . _DB_PREFIX_ . 'psshieldguard_ip`
                 SET `is_whitelisted` = 1,
                     `is_blocked` = 0,
                     `block_level` = 0,
                     `blocked_until` = NULL,
                     `blocked_reason` = NULL,
                     `is_manual` = 0,
                     `updated_at` = "' . pSQL($now) . '"
                 WHERE `id_shop` = ' . $shopId . ' AND `ip_address` = "' . pSQL($ipAddress) . '"'
            );

            return;
        }

        $this->db->execute(
            'UPDATE `' . _DB_PREFIX_ . 'psshieldguard_ip`
             SET `is_whitelisted` = 0,
                 `updated_at` = "' . pSQL($now) . '"
             WHERE `id_shop` = ' . $shopId . ' AND `ip_address` = "' . pSQL($ipAddress) . '"'
        );
    }

    public function deleteIpRecord(int $shopId, string $ipAddress): void
    {
        $this->db->delete(
            'psshieldguard_ip',
            '`id_shop` = ' . $shopId . ' AND `ip_address` = "' . pSQL($ipAddress) . '"'
        );
        $this->db->delete(
            'psshieldguard_reputation',
            '`id_shop` = ' . $shopId . ' AND `ip_address` = "' . pSQL($ipAddress) . '"'
        );
    }

    public function getReputation(int $shopId, string $ipAddress): ?array
    {
        $sql = 'SELECT * FROM `' . _DB_PREFIX_ . 'psshieldguard_reputation` WHERE `id_shop` = ' . $shopId
            . ' AND `ip_address` = "' . pSQL($ipAddress) . '"';

        $row = $this->db->getRow($sql);

        return is_array($row) ? $row : null;
    }

    public function saveReputation(int $shopId, string $ipAddress, array $rep, string $now): void
    {
        $existing = $this->getReputation($shopId, $ipAddress);
        $data = [
            'id_shop' => $shopId,
            'ip_address' => pSQL($ipAddress),
            'score' => (float) ($rep['score'] ?? 0),
            'last_decay_at' => pSQL((string) ($rep['last_decay_at'] ?? $now)),
            'last_event_at' => pSQL((string) ($rep['last_event_at'] ?? $now)),
            'throttle_count' => (int) ($rep['throttle_count'] ?? 0),
            'block_count' => (int) ($rep['block_count'] ?? 0),
            'bot_hits' => (int) ($rep['bot_hits'] ?? 0),
            'attack_hits' => (int) ($rep['attack_hits'] ?? 0),
            'honeypot_hits' => (int) ($rep['honeypot_hits'] ?? 0),
            'login_abuse_hits' => (int) ($rep['login_abuse_hits'] ?? 0),
            'updated_at' => pSQL($now),
        ];

        if ($existing === null) {
            $data['created_at'] = pSQL($now);
            $this->db->insert('psshieldguard_reputation', $data, true);

            return;
        }

        $this->db->update(
            'psshieldguard_reputation',
            $data,
            '`id_shop` = ' . $shopId . ' AND `ip_address` = "' . pSQL($ipAddress) . '"',
            0,
            true
        );
    }

    public function insertEvents(array $events): void
    {
        if (empty($events)) {
            return;
        }

        $values = [];
        foreach ($events as $event) {
            $values[] = '('
                . (int) $event['id_shop'] . ', '
                . '"' . pSQL((string) $event['ip_address']) . '", '
                . '"' . pSQL((string) $event['event_type']) . '", '
                . (int) $event['threat_level'] . ', '
                . (!empty($event['request_uri']) ? '"' . pSQL((string) $event['request_uri']) . '"' : 'NULL') . ', '
                . (!empty($event['http_method']) ? '"' . pSQL((string) $event['http_method']) . '"' : 'NULL') . ', '
                . (!empty($event['user_agent']) ? '"' . pSQL((string) $event['user_agent']) . '"' : 'NULL') . ', '
                . (!empty($event['country_iso']) ? '"' . pSQL((string) $event['country_iso']) . '"' : 'NULL') . ', '
                . (!empty($event['pattern_key']) ? '"' . pSQL((string) $event['pattern_key']) . '"' : 'NULL') . ', '
                . (!empty($event['action_taken']) ? '"' . pSQL((string) $event['action_taken']) . '"' : 'NULL') . ', '
                . (float) $event['score_delta'] . ', '
                . '"' . pSQL((string) $event['created_at']) . '")';
        }

        $sql = 'INSERT INTO `' . _DB_PREFIX_ . 'psshieldguard_events`
            (`id_shop`, `ip_address`, `event_type`, `threat_level`, `request_uri`, `http_method`, `user_agent`, `country_iso`, `pattern_key`, `action_taken`, `score_delta`, `created_at`)
            VALUES ' . implode(', ', $values);

        $this->db->execute($sql);
    }

    public function getDashboardStats(int $shopId): array
    {
        $totalRequests = (int) $this->db->getValue(
            'SELECT COALESCE(SUM(`total_requests`), 0) FROM `' . _DB_PREFIX_ . 'psshieldguard_ip` WHERE `id_shop` = ' . $shopId
        );
        $blockedRequests = (int) $this->db->getValue(
            'SELECT COALESCE(SUM(`blocked_requests`), 0) FROM `' . _DB_PREFIX_ . 'psshieldguard_ip` WHERE `id_shop` = ' . $shopId
        );
        $blockedIps = (int) $this->db->getValue(
            'SELECT COUNT(*) FROM `' . _DB_PREFIX_ . 'psshieldguard_ip` WHERE `id_shop` = ' . $shopId
            . ' AND `is_blocked` = 1 AND (`blocked_until` IS NULL OR `blocked_until` >= NOW())'
        );
        $activeThreats = (int) $this->db->getValue(
            'SELECT COUNT(*) FROM `' . _DB_PREFIX_ . 'psshieldguard_reputation` WHERE `id_shop` = ' . $shopId . ' AND `score` >= 40'
        );
        $botDetections = (int) $this->db->getValue(
            'SELECT COUNT(*) FROM `' . _DB_PREFIX_ . 'psshieldguard_events` WHERE `id_shop` = ' . $shopId
            . ' AND `event_type` = "BOT_DETECTED" AND `created_at` >= DATE_SUB(NOW(), INTERVAL 1 DAY)'
        );

        return [
            'total_requests' => $totalRequests,
            'blocked_requests' => $blockedRequests,
            'active_threats' => $activeThreats,
            'blocked_ips' => $blockedIps,
            'bot_detections' => $botDetections,
        ];
    }

    public function getTopAttackingIps(int $shopId, int $limit = 10): array
    {
        return (array) $this->db->executeS(
            'SELECT `ip_address`, COUNT(*) AS `hits`
             FROM `' . _DB_PREFIX_ . 'psshieldguard_events`
             WHERE `id_shop` = ' . $shopId . ' AND `event_type` IN ("BLOCK", "THROTTLE", "BOT_DETECTED", "ATTACK_PATTERN", "HONEYPOT_TRIGGER")
             GROUP BY `ip_address`
             ORDER BY `hits` DESC
             LIMIT ' . (int) $limit
        );
    }

    public function getTopCountries(int $shopId, int $limit = 10): array
    {
        return (array) $this->db->executeS(
            'SELECT `country_iso`, COUNT(*) AS `hits`
             FROM `' . _DB_PREFIX_ . 'psshieldguard_events`
             WHERE `id_shop` = ' . $shopId . ' AND `country_iso` IS NOT NULL
             GROUP BY `country_iso`
             ORDER BY `hits` DESC
             LIMIT ' . (int) $limit
        );
    }

    public function getTopPatterns(int $shopId, int $limit = 10): array
    {
        return (array) $this->db->executeS(
            'SELECT `pattern_key`, COUNT(*) AS `hits`
             FROM `' . _DB_PREFIX_ . 'psshieldguard_events`
             WHERE `id_shop` = ' . $shopId . ' AND `event_type` = "ATTACK_PATTERN" AND `pattern_key` IS NOT NULL
             GROUP BY `pattern_key`
             ORDER BY `hits` DESC
             LIMIT ' . (int) $limit
        );
    }

    public function getTrafficSeries(int $shopId, int $minutes = 60): array
    {
        $rows = (array) $this->db->executeS(
            'SELECT DATE_FORMAT(`created_at`, "%Y-%m-%d %H:%i") AS `bucket`,
                    SUM(CASE WHEN `event_type` = "REQUEST" THEN 1 ELSE 0 END) AS `requests`,
                    SUM(CASE WHEN `event_type` IN ("BLOCK", "THROTTLE") THEN 1 ELSE 0 END) AS `blocked`,
                    SUM(CASE WHEN `event_type` = "BOT_DETECTED" THEN 1 ELSE 0 END) AS `bots`
             FROM `' . _DB_PREFIX_ . 'psshieldguard_events`
             WHERE `id_shop` = ' . $shopId . '
               AND `created_at` >= DATE_SUB(NOW(), INTERVAL ' . (int) $minutes . ' MINUTE)
             GROUP BY `bucket`
             ORDER BY `bucket` ASC'
        );

        $labels = [];
        $requests = [];
        $blocked = [];
        $bots = [];

        foreach ($rows as $row) {
            $labels[] = (string) $row['bucket'];
            $requests[] = (int) $row['requests'];
            $blocked[] = (int) $row['blocked'];
            $bots[] = (int) $row['bots'];
        }

        return [
            'labels' => $labels,
            'requests' => $requests,
            'blocked' => $blocked,
            'bots' => $bots,
        ];
    }

    public function listIpRows(int $shopId, string $search, int $page, int $limit, string $sortBy, string $sortDirection): array
    {
        $sortable = [
            'ip_address' => 'ip.ip_address',
            'total_requests' => 'ip.total_requests',
            'blocked_requests' => 'ip.blocked_requests',
            'last_request_at' => 'ip.last_request_at',
            'score' => 'rep.score',
            'is_blocked' => 'ip.is_blocked',
        ];

        $sortColumn = $sortable[$sortBy] ?? 'ip.last_request_at';
        $direction = strtoupper($sortDirection) === 'ASC' ? 'ASC' : 'DESC';
        $offset = max(0, ($page - 1) * $limit);

        $where = ' WHERE ip.`id_shop` = ' . $shopId;
        if ($search !== '') {
            $safe = pSQL($search);
            $where .= ' AND (ip.`ip_address` LIKE "%' . $safe . '%" OR ip.`country_iso` LIKE "%' . $safe . '%")';
        }

        $countSql = 'SELECT COUNT(*) FROM `' . _DB_PREFIX_ . 'psshieldguard_ip` ip' . $where;
        $total = (int) $this->db->getValue($countSql);

        $sql = 'SELECT ip.*, ROUND(COALESCE(rep.`score`, 0), 2) AS `score`
                FROM `' . _DB_PREFIX_ . 'psshieldguard_ip` ip
                LEFT JOIN `' . _DB_PREFIX_ . 'psshieldguard_reputation` rep
                       ON rep.`id_shop` = ip.`id_shop` AND rep.`ip_address` = ip.`ip_address`'
            . $where
            . ' ORDER BY ' . $sortColumn . ' ' . $direction
            . ' LIMIT ' . (int) $offset . ', ' . (int) $limit;

        $rows = (array) $this->db->executeS($sql);

        return [
            'rows' => $rows,
            'total' => $total,
        ];
    }

    public function getRecentEvents(int $shopId, int $limit = 50): array
    {
        return (array) $this->db->executeS(
            'SELECT * FROM `' . _DB_PREFIX_ . 'psshieldguard_events`
             WHERE `id_shop` = ' . $shopId . '
             ORDER BY `created_at` DESC
             LIMIT ' . (int) $limit
        );
    }

    public function saveSettingSnapshot(
        string $scope,
        int $shopGroupId,
        int $shopId,
        string $key,
        string $value,
        string $updatedAt
    ): void {
        $sql = 'INSERT INTO `' . _DB_PREFIX_ . 'psshieldguard_settings`
            (`scope`, `id_shop_group`, `id_shop`, `setting_key`, `setting_value`, `updated_at`)
            VALUES ("' . pSQL($scope) . '", ' . $shopGroupId . ', ' . $shopId . ', "' . pSQL($key) . '", "' . pSQL($value, true) . '", "' . pSQL($updatedAt) . '")
            ON DUPLICATE KEY UPDATE
                `setting_value` = VALUES(`setting_value`),
                `updated_at` = VALUES(`updated_at`)';

        $this->db->execute($sql);
    }
}
