<?php

if (!defined('_PS_VERSION_')) {
    exit;
}

class Psshieldguard extends Module
{
    private const CFG_ENABLED = 'PSSHIELDGUARD_ENABLED';
    private const CFG_WINDOW_SECONDS = 'PSSHIELDGUARD_WINDOW_SECONDS';
    private const CFG_MAX_REQUESTS = 'PSSHIELDGUARD_MAX_REQUESTS';
    private const CFG_BAN_MINUTES = 'PSSHIELDGUARD_BAN_MINUTES';

    public function __construct()
    {
        $this->name = 'psshieldguard';
        $this->tab = 'administration';
        $this->version = '1.0.0';
        $this->author = 'Shoaib';
        $this->need_instance = 0;
        $this->bootstrap = true;

        parent::__construct();

        $this->displayName = $this->l('PS Shield Guard');
        $this->description = $this->l('Monitors traffic, detects abusive IP activity, and blocks malicious visitors.');
        $this->ps_versions_compliancy = ['min' => '8.0.0', 'max' => _PS_VERSION_];
    }

    public function install()
    {
        return parent::install()
            && $this->registerHook('actionDispatcherBefore')
            && $this->installConfiguration()
            && $this->installDatabase();
    }

    public function uninstall()
    {
        return $this->uninstallDatabase()
            && $this->uninstallConfiguration()
            && parent::uninstall();
    }

    public function getContent()
    {
        $output = '';

        if (Tools::isSubmit('submitPsshieldguardSettings')) {
            $output .= $this->handleSettingsSubmit();
        }

        if (Tools::isSubmit('submitPsshieldguardAction')) {
            $output .= $this->handleIpActionSubmit();
        }

        $moduleLink = AdminController::$currentIndex . '&configure=' . $this->name . '&token=' . Tools::getAdminTokenLite('AdminModules');

        $this->context->smarty->assign([
            'module_link' => $moduleLink,
            'enabled' => (int) Configuration::get(self::CFG_ENABLED),
            'window_seconds' => (int) Configuration::get(self::CFG_WINDOW_SECONDS),
            'max_requests' => (int) Configuration::get(self::CFG_MAX_REQUESTS),
            'ban_minutes' => (int) Configuration::get(self::CFG_BAN_MINUTES),
            'ip_rows' => $this->getIpRows(),
            'stats' => $this->getDashboardStats(),
        ]);

        return $output . $this->display(__FILE__, 'views/templates/admin/configure.tpl');
    }

    public function hookActionDispatcherBefore(array $params)
    {
        if (!$this->isGuardEnabled()) {
            return;
        }

        if (Tools::isPHPCLI()) {
            return;
        }

        $controllerType = isset($params['controller_type']) ? (int) $params['controller_type'] : 0;
        if (!in_array($controllerType, [(int) Dispatcher::FC_FRONT, (int) Dispatcher::FC_MODULE], true)) {
            return;
        }

        $shopId = (int) $this->context->shop->id;
        $ip = $this->getClientIpAddress();
        if (!$ip) {
            return;
        }

        $now = date('Y-m-d H:i:s');
        $row = $this->getIpRow($shopId, $ip);

        if ($row && (int) $row['is_whitelisted'] === 1) {
            $this->recordRequest($row, $shopId, $ip, $now);

            return;
        }

        if ($row && (int) $row['is_blocked'] === 1) {
            if ((int) $row['is_manual'] === 0 && !empty($row['blocked_until']) && strtotime($row['blocked_until']) <= time()) {
                $this->setBlockedStatus($shopId, $ip, 0, null, '', 0);
                $row['is_blocked'] = 0;
            } else {
                $this->denyRequest((int) Configuration::get(self::CFG_BAN_MINUTES));
            }
        }

        $updated = $this->recordRequest($row, $shopId, $ip, $now);

        if ($updated['is_whitelisted']) {
            return;
        }

        $maxRequests = (int) Configuration::get(self::CFG_MAX_REQUESTS);
        if ($updated['window_requests'] > $maxRequests) {
            $banMinutes = (int) Configuration::get(self::CFG_BAN_MINUTES);
            $blockedUntil = date('Y-m-d H:i:s', time() + ($banMinutes * 60));
            $reason = sprintf('Auto blocked: %d requests in current window', (int) $updated['window_requests']);

            $this->setBlockedStatus($shopId, $ip, 1, $blockedUntil, $reason, 0);
            $this->denyRequest($banMinutes);
        }
    }

    private function installConfiguration()
    {
        return Configuration::updateValue(self::CFG_ENABLED, 1)
            && Configuration::updateValue(self::CFG_WINDOW_SECONDS, 60)
            && Configuration::updateValue(self::CFG_MAX_REQUESTS, 180)
            && Configuration::updateValue(self::CFG_BAN_MINUTES, 120);
    }

    private function uninstallConfiguration()
    {
        return Configuration::deleteByName(self::CFG_ENABLED)
            && Configuration::deleteByName(self::CFG_WINDOW_SECONDS)
            && Configuration::deleteByName(self::CFG_MAX_REQUESTS)
            && Configuration::deleteByName(self::CFG_BAN_MINUTES);
    }

    private function installDatabase()
    {
        $sql = 'CREATE TABLE IF NOT EXISTS `' . _DB_PREFIX_ . 'psshieldguard_ip` (
            `id_psshieldguard_ip` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `id_shop` INT UNSIGNED NOT NULL,
            `ip_address` VARCHAR(45) NOT NULL,
            `total_requests` INT UNSIGNED NOT NULL DEFAULT 0,
            `window_requests` INT UNSIGNED NOT NULL DEFAULT 0,
            `window_started_at` DATETIME NULL,
            `last_request_at` DATETIME NULL,
            `last_user_agent` VARCHAR(255) NULL,
            `is_blocked` TINYINT(1) UNSIGNED NOT NULL DEFAULT 0,
            `blocked_until` DATETIME NULL,
            `blocked_reason` VARCHAR(255) NULL,
            `is_manual` TINYINT(1) UNSIGNED NOT NULL DEFAULT 0,
            `is_whitelisted` TINYINT(1) UNSIGNED NOT NULL DEFAULT 0,
            `created_at` DATETIME NOT NULL,
            `updated_at` DATETIME NOT NULL,
            PRIMARY KEY (`id_psshieldguard_ip`),
            UNIQUE KEY `uniq_shop_ip` (`id_shop`, `ip_address`),
            KEY `idx_blocked` (`is_blocked`),
            KEY `idx_last_request` (`last_request_at`)
        ) ENGINE=' . _MYSQL_ENGINE_ . ' DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;';

        return Db::getInstance()->execute($sql);
    }

    private function uninstallDatabase()
    {
        $sql = 'DROP TABLE IF EXISTS `' . _DB_PREFIX_ . 'psshieldguard_ip`';

        return Db::getInstance()->execute($sql);
    }

    private function isGuardEnabled()
    {
        return (bool) Configuration::get(self::CFG_ENABLED);
    }

    private function getClientIpAddress()
    {
        $keys = [
            'HTTP_CF_CONNECTING_IP',
            'HTTP_X_REAL_IP',
            'HTTP_X_FORWARDED_FOR',
            'REMOTE_ADDR',
        ];

        foreach ($keys as $key) {
            if (empty($_SERVER[$key])) {
                continue;
            }

            $raw = trim((string) $_SERVER[$key]);
            if ($key === 'HTTP_X_FORWARDED_FOR') {
                $parts = explode(',', $raw);
                $raw = trim($parts[0]);
            }

            if (filter_var($raw, FILTER_VALIDATE_IP)) {
                return $raw;
            }
        }

        return null;
    }

    private function getIpRow($shopId, $ip)
    {
        $sql = 'SELECT * FROM `' . _DB_PREFIX_ . 'psshieldguard_ip`
            WHERE `id_shop` = ' . (int) $shopId . ' AND `ip_address` = "' . pSQL($ip) . '"';

        return Db::getInstance()->getRow($sql);
    }

    private function recordRequest($row, $shopId, $ip, $now)
    {
        $windowSeconds = max(5, (int) Configuration::get(self::CFG_WINDOW_SECONDS));
        $userAgent = isset($_SERVER['HTTP_USER_AGENT']) ? Tools::substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 255) : '';

        if (!$row) {
            Db::getInstance()->insert('psshieldguard_ip', [
                'id_shop' => (int) $shopId,
                'ip_address' => pSQL($ip),
                'total_requests' => 1,
                'window_requests' => 1,
                'window_started_at' => pSQL($now),
                'last_request_at' => pSQL($now),
                'last_user_agent' => pSQL($userAgent),
                'is_blocked' => 0,
                'blocked_until' => null,
                'blocked_reason' => '',
                'is_manual' => 0,
                'is_whitelisted' => 0,
                'created_at' => pSQL($now),
                'updated_at' => pSQL($now),
            ], true);

            return [
                'window_requests' => 1,
                'total_requests' => 1,
                'is_whitelisted' => 0,
            ];
        }

        $windowStarted = !empty($row['window_started_at']) ? strtotime($row['window_started_at']) : 0;
        $windowRequests = (int) $row['window_requests'];

        if (!$windowStarted || (time() - $windowStarted) >= $windowSeconds) {
            $windowRequests = 1;
            $windowStartedAt = $now;
        } else {
            $windowRequests++;
            $windowStartedAt = $row['window_started_at'];
        }

        $data = [
            'total_requests' => (int) $row['total_requests'] + 1,
            'window_requests' => $windowRequests,
            'window_started_at' => pSQL($windowStartedAt),
            'last_request_at' => pSQL($now),
            'last_user_agent' => pSQL($userAgent),
            'updated_at' => pSQL($now),
        ];

        Db::getInstance()->update(
            'psshieldguard_ip',
            $data,
            '`id_shop` = ' . (int) $shopId . ' AND `ip_address` = "' . pSQL($ip) . '"',
            0,
            false,
            true
        );

        return [
            'window_requests' => $windowRequests,
            'total_requests' => (int) $data['total_requests'],
            'is_whitelisted' => (int) $row['is_whitelisted'],
        ];
    }

    private function setBlockedStatus($shopId, $ip, $isBlocked, $blockedUntil, $reason, $isManual)
    {
        return Db::getInstance()->update(
            'psshieldguard_ip',
            [
                'is_blocked' => (int) $isBlocked,
                'blocked_until' => $blockedUntil ? pSQL($blockedUntil) : null,
                'blocked_reason' => pSQL((string) $reason),
                'is_manual' => (int) $isManual,
                'updated_at' => pSQL(date('Y-m-d H:i:s')),
            ],
            '`id_shop` = ' . (int) $shopId . ' AND `ip_address` = "' . pSQL($ip) . '"',
            0,
            true
        );
    }

    private function denyRequest($banMinutes)
    {
        header('HTTP/1.1 429 Too Many Requests');
        header('Content-Type: text/html; charset=utf-8');

        if ((int) $banMinutes > 0) {
            header('Retry-After: ' . ((int) $banMinutes * 60));
        }

        exit('<!doctype html><html><head><title>Too Many Requests</title></head><body style="font-family:Arial,sans-serif;padding:30px;">'
            . '<h1>Access Temporarily Limited</h1>'
            . '<p>Your IP has been temporarily blocked due to abnormal request volume.</p>'
            . '</body></html>');
    }

    private function handleSettingsSubmit()
    {
        $enabled = (int) Tools::getValue('PSSHIELDGUARD_ENABLED', 0);
        $windowSeconds = (int) Tools::getValue('PSSHIELDGUARD_WINDOW_SECONDS', 60);
        $maxRequests = (int) Tools::getValue('PSSHIELDGUARD_MAX_REQUESTS', 180);
        $banMinutes = (int) Tools::getValue('PSSHIELDGUARD_BAN_MINUTES', 120);

        $windowSeconds = max(5, $windowSeconds);
        $maxRequests = max(10, $maxRequests);
        $banMinutes = max(1, $banMinutes);

        Configuration::updateValue(self::CFG_ENABLED, $enabled);
        Configuration::updateValue(self::CFG_WINDOW_SECONDS, $windowSeconds);
        Configuration::updateValue(self::CFG_MAX_REQUESTS, $maxRequests);
        Configuration::updateValue(self::CFG_BAN_MINUTES, $banMinutes);

        return $this->displayConfirmation($this->l('Settings saved successfully.'));
    }

    private function handleIpActionSubmit()
    {
        $ip = trim((string) Tools::getValue('ip_address'));
        $action = trim((string) Tools::getValue('ip_action'));

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return $this->displayError($this->l('Invalid IP address.'));
        }

        $shopId = (int) $this->context->shop->id;
        $row = $this->getIpRow($shopId, $ip);

        if (!$row) {
            Db::getInstance()->insert('psshieldguard_ip', [
                'id_shop' => $shopId,
                'ip_address' => pSQL($ip),
                'total_requests' => 0,
                'window_requests' => 0,
                'window_started_at' => pSQL(date('Y-m-d H:i:s')),
                'last_request_at' => null,
                'last_user_agent' => '',
                'is_blocked' => 0,
                'blocked_until' => null,
                'blocked_reason' => '',
                'is_manual' => 0,
                'is_whitelisted' => 0,
                'created_at' => pSQL(date('Y-m-d H:i:s')),
                'updated_at' => pSQL(date('Y-m-d H:i:s')),
            ], true);
        }

        if ($action === 'block') {
            $this->setBlockedStatus($shopId, $ip, 1, null, 'Manual block by admin', 1);

            return $this->displayConfirmation($this->l('IP blocked manually.'));
        }

        if ($action === 'unblock') {
            $this->setBlockedStatus($shopId, $ip, 0, null, '', 0);

            return $this->displayConfirmation($this->l('IP unblocked successfully.'));
        }

        if ($action === 'whitelist') {
            Db::getInstance()->update(
                'psshieldguard_ip',
                [
                    'is_whitelisted' => 1,
                    'is_blocked' => 0,
                    'blocked_until' => null,
                    'blocked_reason' => '',
                    'is_manual' => 0,
                    'updated_at' => pSQL(date('Y-m-d H:i:s')),
                ],
                '`id_shop` = ' . (int) $shopId . ' AND `ip_address` = "' . pSQL($ip) . '"',
                0,
                true
            );

            return $this->displayConfirmation($this->l('IP whitelisted.'));
        }

        if ($action === 'unwhitelist') {
            Db::getInstance()->update(
                'psshieldguard_ip',
                [
                    'is_whitelisted' => 0,
                    'updated_at' => pSQL(date('Y-m-d H:i:s')),
                ],
                '`id_shop` = ' . (int) $shopId . ' AND `ip_address` = "' . pSQL($ip) . '"'
            );

            return $this->displayConfirmation($this->l('IP removed from whitelist.'));
        }

        return $this->displayError($this->l('Unknown action requested.'));
    }

    private function getIpRows()
    {
        $shopId = (int) $this->context->shop->id;

        $sql = 'SELECT `ip_address`, `total_requests`, `window_requests`, `last_request_at`, `last_user_agent`,
                    `is_blocked`, `blocked_until`, `blocked_reason`, `is_manual`, `is_whitelisted`
                FROM `' . _DB_PREFIX_ . 'psshieldguard_ip`
                WHERE `id_shop` = ' . $shopId . '
                ORDER BY `is_blocked` DESC, `total_requests` DESC
                LIMIT 300';

        return Db::getInstance()->executeS($sql);
    }

    private function getDashboardStats()
    {
        $shopId = (int) $this->context->shop->id;
        $table = _DB_PREFIX_ . 'psshieldguard_ip';

        $totalIps = (int) Db::getInstance()->getValue('SELECT COUNT(*) FROM `' . $table . '` WHERE `id_shop` = ' . $shopId);
        $blockedIps = (int) Db::getInstance()->getValue('SELECT COUNT(*) FROM `' . $table . '` WHERE `id_shop` = ' . $shopId . ' AND `is_blocked` = 1');
        $whitelistedIps = (int) Db::getInstance()->getValue('SELECT COUNT(*) FROM `' . $table . '` WHERE `id_shop` = ' . $shopId . ' AND `is_whitelisted` = 1');

        return [
            'total_ips' => $totalIps,
            'blocked_ips' => $blockedIps,
            'whitelisted_ips' => $whitelistedIps,
        ];
    }
}
