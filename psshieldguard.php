<?php
/**
 * PS Shield Guard main module class.
 *
 * @author    Prestashopai
 * @copyright 2026 Prestashopai
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License (AFL 3.0)
 */

declare(strict_types=1);

if (!defined('_PS_VERSION_')) {
    exit;
}

use Psshieldguard\Repository\SecurityRepository;
use Psshieldguard\Service\AttackPatternScanner;
use Psshieldguard\Service\BotDetector;
use Psshieldguard\Service\ClientIpResolver;
use Psshieldguard\Service\EventLogger;
use Psshieldguard\Service\GeoSecurity;
use Psshieldguard\Service\RateLimiter;
use Psshieldguard\Service\ReputationManager;
use Psshieldguard\Service\SecurityGateway;

class Psshieldguard extends Module
{
    private const CONFIG_DEFAULTS = [
        'PSSHIELDGUARD_ENABLED' => 1,
        'PSSHIELDGUARD_WINDOW_SECONDS' => 60,
        'PSSHIELDGUARD_SOFT_WINDOW_LIMIT' => 90,
        'PSSHIELDGUARD_HARD_WINDOW_LIMIT' => 180,
        'PSSHIELDGUARD_BUCKET_CAPACITY' => 120,
        'PSSHIELDGUARD_BUCKET_REFILL_PER_SECOND' => 2.0,
        'PSSHIELDGUARD_SOFT_BLOCK_MINUTES' => 30,
        'PSSHIELDGUARD_HARD_BLOCK_MINUTES' => 240,
        'PSSHIELDGUARD_THROTTLE_SECONDS' => 20,
        'PSSHIELDGUARD_REPUTATION_DECAY_PER_MINUTE' => 0.8,
        'PSSHIELDGUARD_REPUTATION_THROTTLE_THRESHOLD' => 45,
        'PSSHIELDGUARD_REPUTATION_BLOCK_THRESHOLD' => 85,
        'PSSHIELDGUARD_BOT_DETECTION_ENABLED' => 1,
        'PSSHIELDGUARD_PATTERN_DETECTION_ENABLED' => 1,
        'PSSHIELDGUARD_HONEYPOT_ENABLED' => 1,
        'PSSHIELDGUARD_GEO_MODE' => 'off',
        'PSSHIELDGUARD_GEO_COUNTRY_LIST' => '',
        'PSSHIELDGUARD_GEO_LOOKUP_MODE' => 'auto',
        'PSSHIELDGUARD_GEOIP_DB_PATH' => '',
        'PSSHIELDGUARD_GEO_TRUST_HEADERS' => 1,
        'PSSHIELDGUARD_LOGIN_PROTECTION_ENABLED' => 1,
        'PSSHIELDGUARD_LOG_REQUESTS' => 1,
        'PSSHIELDGUARD_TRUSTED_PROXIES' => '',
    ];

    private const VALID_GEO_MODES = ['off', 'allow', 'block', 'throttle'];
    private const VALID_GEO_LOOKUP_MODES = ['auto', 'header', 'maxmind'];

    private static bool $autoloadRegistered = false;

    private ?SecurityRepository $repository = null;

    private ?SecurityGateway $securityGateway = null;

    /** @var array<string, mixed>|null */
    private ?array $geoLookupTestResult = null;

    public function __construct()
    {
        $this->registerModuleAutoload();

        $this->name = 'psshieldguard';
        $this->tab = 'administration';
        $this->version = '2.0.1';
        $this->author = 'Prestashopai';
        $this->need_instance = 0;
        $this->bootstrap = true;

        parent::__construct();

        $this->displayName = $this->trans('PS Shield Guard', [], 'Modules.Psshieldguard.Admin');
        $this->description = $this->trans(
            'Enterprise-grade security firewall with bot detection, reputation scoring, and rate limiting.',
            [],
            'Modules.Psshieldguard.Admin'
        );
        $this->ps_versions_compliancy = ['min' => '8.0.0', 'max' => _PS_VERSION_];
    }

    public function install(): bool
    {
        return parent::install()
            && $this->registerHook('actionDispatcherBefore')
            && $this->registerHook('displayBackOfficeHeader')
            && $this->installDatabase()
            && $this->installConfiguration();
    }

    public function uninstall(): bool
    {
        return $this->uninstallDatabase()
            && $this->uninstallConfiguration()
            && parent::uninstall();
    }

    /** @param array<string, mixed> $params */
    public function hookActionDispatcherBefore(array $params): void
    {
        if (!$this->isModuleEnabled()) {
            return;
        }

        if (Tools::isPHPCLI()) {
            return;
        }

        $controllerType = isset($params['controller_type']) ? (int) $params['controller_type'] : 0;
        if (!in_array($controllerType, [(int) Dispatcher::FC_FRONT, (int) Dispatcher::FC_MODULE], true)) {
            return;
        }

        $shopId = $this->getRuntimeShopId();
        if ($shopId <= 0) {
            return;
        }

        $decision = $this->getSecurityGateway()->inspect($_SERVER, $shopId, $this->getRuntimeConfig());
        if (($decision['action'] ?? 'allow') === 'allow') {
            return;
        }

        $statusCode = (int) ($decision['status_code'] ?? 403);
        $retryAfter = (int) ($decision['retry_after'] ?? 0);
        $reason = (string) ($decision['reason'] ?? 'blocked');

        $this->renderDeniedResponse($statusCode, $retryAfter, $reason);
    }

    /** @param array<string, mixed> $params */
    public function hookDisplayBackOfficeHeader(array $params): void
    {
        unset($params);

        if ((string) Tools::getValue('configure') !== $this->name) {
            return;
        }

        $this->context->controller->addCSS($this->_path . 'views/css/admin.css');
        $this->context->controller->addJS($this->_path . 'views/js/admin.js');
    }

    public function getContent(): string
    {
        $output = '';

        if (Tools::isSubmit('submitPsshieldguardGeoTest')) {
            $output .= $this->handleGeoLookupTestSubmit();
        }

        if (Tools::isSubmit('submitPsshieldguardGeoRules')) {
            $output .= $this->handleGeoRulesSubmit();
        }

        if (Tools::isSubmit('submitPsshieldguardFilter')) {
            $output .= $this->handleFilterSubmit();
        }

        if (Tools::isSubmit('submitPsshieldguardSettings')) {
            $output .= $this->handleSettingsSubmit();
        }

        if (Tools::isSubmit('submitPsshieldguardIpAction')) {
            $output .= $this->handleIpActionSubmit();
        }

        if (Tools::isSubmit('submitPsshieldguardBulkAction')) {
            $output .= $this->handleBulkActionSubmit();
        }

        $shopId = $this->getRuntimeShopId();
        $query = [
            'search' => trim((string) Tools::getValue('pssg_search', '')),
            'page' => max(1, (int) Tools::getValue('pssg_page', 1)),
            'limit' => min(100, max(10, (int) Tools::getValue('pssg_limit', 25))),
            'sort_by' => (string) Tools::getValue('pssg_sort', 'last_request_at'),
            'sort_dir' => strtoupper((string) Tools::getValue('pssg_dir', 'DESC')) === 'ASC' ? 'ASC' : 'DESC',
        ];

        $listing = $this->getRepository()->listIpRows(
            $shopId,
            $query['search'],
            $query['page'],
            $query['limit'],
            $query['sort_by'],
            $query['sort_dir']
        );

        $stats = $this->getRepository()->getDashboardStats($shopId);
        $chart = $this->getRepository()->getTrafficSeries($shopId, 60);
        $geoSettings = $this->getGeoSettings();

        $total = (int) ($listing['total'] ?? 0);
        $pages = max(1, (int) ceil($total / max(1, $query['limit'])));

        $this->context->smarty->assign([
            'module_link' => $this->getModuleLink(),
            'csrf_token' => $this->getCsrfToken(),
            'scope_label' => $this->getScopeLabel(),
            'stats' => $stats,
            'top_ips' => $this->getRepository()->getTopAttackingIps($shopId),
            'top_countries' => $this->getRepository()->getTopCountries($shopId),
            'top_patterns' => $this->getRepository()->getTopPatterns($shopId),
            'geo_settings' => $geoSettings,
            'geo_status' => $this->getGeoStatus($geoSettings),
            'geo_test_result' => $this->geoLookupTestResult,
            'geo_country_tags' => $this->parseCountryList((string) $geoSettings['country_list']),
            'recent_events' => $this->getRepository()->getRecentEvents($shopId, 30),
            'ip_rows' => $listing['rows'] ?? [],
            'pagination' => [
                'page' => $query['page'],
                'pages' => $pages,
                'total' => $total,
                'limit' => $query['limit'],
            ],
            'filters' => $query,
            'chart_labels_json' => $this->encodeJsonArray($chart['labels'] ?? []),
            'chart_requests_json' => $this->encodeJsonArray($chart['requests'] ?? []),
            'chart_blocked_json' => $this->encodeJsonArray($chart['blocked'] ?? []),
            'chart_bots_json' => $this->encodeJsonArray($chart['bots'] ?? []),
        ]);

        $template = $this->display(__FILE__, 'views/templates/admin/configure.tpl');
        $template = str_replace('<!-- PSSG_SETTINGS_FORM -->', $this->renderSettingsForm(), $template);

        return $output . $template;
    }

    private function handleFilterSubmit(): string
    {
        if (!$this->isValidCsrfToken()) {
            return $this->displayError($this->trans('Invalid security token.', [], 'Modules.Psshieldguard.Admin'));
        }

        $search = trim((string) Tools::getValue('pssg_search', ''));
        $limit = min(100, max(10, (int) Tools::getValue('pssg_limit', 25)));

        $redirect = $this->getModuleLink()
            . '&pssg_page=1'
            . '&pssg_limit=' . $limit
            . '&pssg_search=' . urlencode($search);

        Tools::redirectAdmin($redirect);

        return '';
    }

    private function registerModuleAutoload(): void
    {
        if (self::$autoloadRegistered) {
            return;
        }

        spl_autoload_register(function (string $class): void {
            $prefix = 'Psshieldguard\\';
            if (strpos($class, $prefix) !== 0) {
                return;
            }

            $relative = str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
            $file = __DIR__ . '/src/' . $relative;
            if (file_exists($file)) {
                require_once $file;
            }
        });

        self::$autoloadRegistered = true;
    }

    private function installDatabase(): bool
    {
        return $this->runSqlFile($this->local_path . 'sql/install.sql');
    }

    private function uninstallDatabase(): bool
    {
        return $this->runSqlFile($this->local_path . 'sql/uninstall.sql');
    }

    private function installConfiguration(): bool
    {
        foreach (self::CONFIG_DEFAULTS as $key => $value) {
            if (!Configuration::updateValue($key, $value)) {
                return false;
            }
        }

        return true;
    }

    private function uninstallConfiguration(): bool
    {
        foreach (array_keys(self::CONFIG_DEFAULTS) as $key) {
            Configuration::deleteByName($key);
        }

        return true;
    }

    private function runSqlFile(string $path): bool
    {
        if (!is_file($path)) {
            return false;
        }

        $sql = file_get_contents($path);
        if ($sql === false) {
            return false;
        }

        $sql = str_replace(['PREFIX_', 'ENGINE_TYPE'], [_DB_PREFIX_, _MYSQL_ENGINE_], $sql);
        $queries = preg_split('/;\s*[\r\n]+/', $sql);
        if (!is_array($queries)) {
            return false;
        }

        foreach ($queries as $query) {
            $statement = trim($query);
            if ($statement === '') {
                continue;
            }

            if (!Db::getInstance()->execute($statement)) {
                return false;
            }
        }

        return true;
    }

    private function isModuleEnabled(): bool
    {
        return (bool) $this->getContextConfigValue('PSSHIELDGUARD_ENABLED', 1);
    }

    private function getRuntimeConfig(): array
    {
        return [
            'window_seconds' => (int) $this->getContextConfigValue('PSSHIELDGUARD_WINDOW_SECONDS', 60),
            'soft_window_limit' => (int) $this->getContextConfigValue('PSSHIELDGUARD_SOFT_WINDOW_LIMIT', 90),
            'hard_window_limit' => (int) $this->getContextConfigValue('PSSHIELDGUARD_HARD_WINDOW_LIMIT', 180),
            'bucket_capacity' => (float) $this->getContextConfigValue('PSSHIELDGUARD_BUCKET_CAPACITY', 120),
            'bucket_refill_per_second' => (float) $this->getContextConfigValue('PSSHIELDGUARD_BUCKET_REFILL_PER_SECOND', 2),
            'soft_block_minutes' => (int) $this->getContextConfigValue('PSSHIELDGUARD_SOFT_BLOCK_MINUTES', 30),
            'hard_block_minutes' => (int) $this->getContextConfigValue('PSSHIELDGUARD_HARD_BLOCK_MINUTES', 240),
            'throttle_seconds' => (int) $this->getContextConfigValue('PSSHIELDGUARD_THROTTLE_SECONDS', 20),
            'reputation_decay_per_minute' => (float) $this->getContextConfigValue('PSSHIELDGUARD_REPUTATION_DECAY_PER_MINUTE', 0.8),
            'reputation_throttle_threshold' => (float) $this->getContextConfigValue('PSSHIELDGUARD_REPUTATION_THROTTLE_THRESHOLD', 45),
            'reputation_block_threshold' => (float) $this->getContextConfigValue('PSSHIELDGUARD_REPUTATION_BLOCK_THRESHOLD', 85),
            'bot_detection_enabled' => (int) $this->getContextConfigValue('PSSHIELDGUARD_BOT_DETECTION_ENABLED', 1) === 1,
            'pattern_detection_enabled' => (int) $this->getContextConfigValue('PSSHIELDGUARD_PATTERN_DETECTION_ENABLED', 1) === 1,
            'honeypot_enabled' => (int) $this->getContextConfigValue('PSSHIELDGUARD_HONEYPOT_ENABLED', 1) === 1,
            'geo_mode' => (string) $this->getContextConfigValue('PSSHIELDGUARD_GEO_MODE', 'off'),
            'geo_country_list' => (string) $this->getContextConfigValue('PSSHIELDGUARD_GEO_COUNTRY_LIST', ''),
            'geo_lookup_mode' => (string) $this->getContextConfigValue('PSSHIELDGUARD_GEO_LOOKUP_MODE', 'auto'),
            'geoip_database_path' => (string) $this->getContextConfigValue('PSSHIELDGUARD_GEOIP_DB_PATH', ''),
            'geo_trust_headers' => (int) $this->getContextConfigValue('PSSHIELDGUARD_GEO_TRUST_HEADERS', 1) === 1,
            'login_protection_enabled' => (int) $this->getContextConfigValue('PSSHIELDGUARD_LOGIN_PROTECTION_ENABLED', 1) === 1,
            'log_requests' => (int) $this->getContextConfigValue('PSSHIELDGUARD_LOG_REQUESTS', 1) === 1,
        ];
    }

    private function getSecurityGateway(): SecurityGateway
    {
        if ($this->securityGateway !== null) {
            return $this->securityGateway;
        }

        $trustedProxiesRaw = (string) $this->getContextConfigValue('PSSHIELDGUARD_TRUSTED_PROXIES', '');
        $trustedProxies = array_filter(array_map('trim', explode(',', $trustedProxiesRaw)));

        $repository = $this->getRepository();
        $this->securityGateway = new SecurityGateway(
            $repository,
            new ClientIpResolver($trustedProxies),
            new RateLimiter(),
            new ReputationManager(),
            new BotDetector(),
            new GeoSecurity(),
            new AttackPatternScanner(),
            new EventLogger($repository)
        );

        return $this->securityGateway;
    }

    private function getRepository(): SecurityRepository
    {
        if ($this->repository === null) {
            $this->repository = new SecurityRepository();
        }

        return $this->repository;
    }

    private function getRuntimeShopId(): int
    {
        if (isset($this->context->shop) && $this->context->shop instanceof Shop) {
            return (int) $this->context->shop->id;
        }

        $shopId = (int) Shop::getContextShopID();
        if ($shopId > 0) {
            return $shopId;
        }

        return (int) Configuration::get('PS_SHOP_DEFAULT');
    }

    private function getScopeContext(): array
    {
        $scope = 'all';
        $shopId = 0;
        $shopGroupId = 0;

        $contextType = Shop::getContext();
        if ($contextType === Shop::CONTEXT_SHOP) {
            $scope = 'shop';
            $shopId = (int) Shop::getContextShopID();
        } elseif ($contextType === Shop::CONTEXT_GROUP) {
            $scope = 'group';
            $shopGroupId = (int) Shop::getContextShopGroupID();
        }

        return [
            'scope' => $scope,
            'id_shop' => $shopId,
            'id_shop_group' => $shopGroupId,
        ];
    }

    private function getScopeLabel(): string
    {
        $scope = $this->getScopeContext()['scope'];
        if ($scope === 'shop') {
            return $this->trans('Scope: This shop', [], 'Modules.Psshieldguard.Admin');
        }

        if ($scope === 'group') {
            return $this->trans('Scope: Shop group', [], 'Modules.Psshieldguard.Admin');
        }

        return $this->trans('Scope: All shops', [], 'Modules.Psshieldguard.Admin');
    }

    /** @param mixed $default */
    private function getContextConfigValue(string $key, $default)
    {
        $scope = $this->getScopeContext();
        $value = Configuration::get($key, null, (int) $scope['id_shop_group'], (int) $scope['id_shop']);

        return $value !== false && $value !== null ? $value : $default;
    }

    /** @param mixed $value */
    private function saveContextConfigValue(string $key, $value): bool
    {
        $scope = $this->getScopeContext();
        $saved = Configuration::updateValue(
            $key,
            $value,
            false,
            (int) $scope['id_shop_group'],
            (int) $scope['id_shop']
        );

        if ($saved) {
            $this->getRepository()->saveSettingSnapshot(
                (string) $scope['scope'],
                (int) $scope['id_shop_group'],
                (int) $scope['id_shop'],
                $key,
                (string) $value,
                date('Y-m-d H:i:s')
            );
        }

        return $saved;
    }

    private function handleSettingsSubmit(): string
    {
        if (!$this->isValidCsrfToken()) {
            return $this->displayError($this->trans('Invalid security token.', [], 'Modules.Psshieldguard.Admin'));
        }

        $config = [
            'PSSHIELDGUARD_ENABLED' => (int) Tools::getValue('PSSHIELDGUARD_ENABLED', 1) === 1 ? 1 : 0,
            'PSSHIELDGUARD_WINDOW_SECONDS' => max(5, (int) Tools::getValue('PSSHIELDGUARD_WINDOW_SECONDS', 60)),
            'PSSHIELDGUARD_SOFT_WINDOW_LIMIT' => max(5, (int) Tools::getValue('PSSHIELDGUARD_SOFT_WINDOW_LIMIT', 90)),
            'PSSHIELDGUARD_HARD_WINDOW_LIMIT' => max(6, (int) Tools::getValue('PSSHIELDGUARD_HARD_WINDOW_LIMIT', 180)),
            'PSSHIELDGUARD_BUCKET_CAPACITY' => max(1, (float) Tools::getValue('PSSHIELDGUARD_BUCKET_CAPACITY', 120)),
            'PSSHIELDGUARD_BUCKET_REFILL_PER_SECOND' => max(0.05, (float) Tools::getValue('PSSHIELDGUARD_BUCKET_REFILL_PER_SECOND', 2)),
            'PSSHIELDGUARD_SOFT_BLOCK_MINUTES' => max(1, (int) Tools::getValue('PSSHIELDGUARD_SOFT_BLOCK_MINUTES', 30)),
            'PSSHIELDGUARD_HARD_BLOCK_MINUTES' => max(1, (int) Tools::getValue('PSSHIELDGUARD_HARD_BLOCK_MINUTES', 240)),
            'PSSHIELDGUARD_THROTTLE_SECONDS' => max(5, (int) Tools::getValue('PSSHIELDGUARD_THROTTLE_SECONDS', 20)),
            'PSSHIELDGUARD_REPUTATION_DECAY_PER_MINUTE' => max(0.01, (float) Tools::getValue('PSSHIELDGUARD_REPUTATION_DECAY_PER_MINUTE', 0.8)),
            'PSSHIELDGUARD_REPUTATION_THROTTLE_THRESHOLD' => max(1, (float) Tools::getValue('PSSHIELDGUARD_REPUTATION_THROTTLE_THRESHOLD', 45)),
            'PSSHIELDGUARD_REPUTATION_BLOCK_THRESHOLD' => max(2, (float) Tools::getValue('PSSHIELDGUARD_REPUTATION_BLOCK_THRESHOLD', 85)),
            'PSSHIELDGUARD_BOT_DETECTION_ENABLED' => (int) Tools::getValue('PSSHIELDGUARD_BOT_DETECTION_ENABLED', 1) === 1 ? 1 : 0,
            'PSSHIELDGUARD_PATTERN_DETECTION_ENABLED' => (int) Tools::getValue('PSSHIELDGUARD_PATTERN_DETECTION_ENABLED', 1) === 1 ? 1 : 0,
            'PSSHIELDGUARD_HONEYPOT_ENABLED' => (int) Tools::getValue('PSSHIELDGUARD_HONEYPOT_ENABLED', 1) === 1 ? 1 : 0,
            'PSSHIELDGUARD_LOGIN_PROTECTION_ENABLED' => (int) Tools::getValue('PSSHIELDGUARD_LOGIN_PROTECTION_ENABLED', 1) === 1 ? 1 : 0,
            'PSSHIELDGUARD_LOG_REQUESTS' => (int) Tools::getValue('PSSHIELDGUARD_LOG_REQUESTS', 1) === 1 ? 1 : 0,
            'PSSHIELDGUARD_TRUSTED_PROXIES' => trim((string) Tools::getValue('PSSHIELDGUARD_TRUSTED_PROXIES', '')),
        ];

        if ($config['PSSHIELDGUARD_HARD_WINDOW_LIMIT'] <= $config['PSSHIELDGUARD_SOFT_WINDOW_LIMIT']) {
            $config['PSSHIELDGUARD_HARD_WINDOW_LIMIT'] = $config['PSSHIELDGUARD_SOFT_WINDOW_LIMIT'] + 1;
        }

        if ($config['PSSHIELDGUARD_REPUTATION_BLOCK_THRESHOLD'] <= $config['PSSHIELDGUARD_REPUTATION_THROTTLE_THRESHOLD']) {
            $config['PSSHIELDGUARD_REPUTATION_BLOCK_THRESHOLD'] = $config['PSSHIELDGUARD_REPUTATION_THROTTLE_THRESHOLD'] + 1;
        }

        foreach ($config as $key => $value) {
            if (!$this->saveContextConfigValue($key, $value)) {
                return $this->displayError($this->trans('Failed to save settings.', [], 'Modules.Psshieldguard.Admin'));
            }
        }

        $this->securityGateway = null;

        return $this->displayConfirmation($this->trans('Settings saved successfully.', [], 'Modules.Psshieldguard.Admin'));
    }

    private function handleGeoRulesSubmit(): string
    {
        if (!$this->isValidCsrfToken()) {
            return $this->displayError($this->trans('Invalid security token.', [], 'Modules.Psshieldguard.Admin'));
        }

        $mode = strtolower(trim((string) Tools::getValue('PSSHIELDGUARD_GEO_MODE', 'off')));
        if (!in_array($mode, self::VALID_GEO_MODES, true)) {
            $mode = 'off';
        }

        $lookupMode = strtolower(trim((string) Tools::getValue('PSSHIELDGUARD_GEO_LOOKUP_MODE', 'auto')));
        if (!in_array($lookupMode, self::VALID_GEO_LOOKUP_MODES, true)) {
            $lookupMode = 'auto';
        }

        $countryListRaw = (string) Tools::getValue('PSSHIELDGUARD_GEO_COUNTRY_LIST', '');
        $countryList = $this->normalizeCountryList($countryListRaw);
        $dbPath = trim((string) Tools::getValue('PSSHIELDGUARD_GEOIP_DB_PATH', ''));
        $trustHeaders = (int) Tools::getValue('PSSHIELDGUARD_GEO_TRUST_HEADERS', 1) === 1 ? 1 : 0;

        $geoConfig = [
            'PSSHIELDGUARD_GEO_MODE' => $mode,
            'PSSHIELDGUARD_GEO_COUNTRY_LIST' => $countryList,
            'PSSHIELDGUARD_GEO_LOOKUP_MODE' => $lookupMode,
            'PSSHIELDGUARD_GEOIP_DB_PATH' => $dbPath,
            'PSSHIELDGUARD_GEO_TRUST_HEADERS' => $trustHeaders,
        ];

        foreach ($geoConfig as $key => $value) {
            if (!$this->saveContextConfigValue($key, $value)) {
                return $this->displayError($this->trans('Failed to save country rules.', [], 'Modules.Psshieldguard.Admin'));
            }
        }

        $this->securityGateway = null;

        $output = $this->displayConfirmation($this->trans('Country access rules saved successfully.', [], 'Modules.Psshieldguard.Admin'));
        if ($lookupMode === 'maxmind' && $dbPath !== '' && !is_file($dbPath)) {
            $output .= $this->displayWarning($this->trans('MaxMind database path does not exist on disk.', [], 'Modules.Psshieldguard.Admin'));
        }

        return $output;
    }

    private function handleGeoLookupTestSubmit(): string
    {
        if (!$this->isValidCsrfToken()) {
            return $this->displayError($this->trans('Invalid security token.', [], 'Modules.Psshieldguard.Admin'));
        }

        $testIp = trim((string) Tools::getValue('pssg_test_ip', ''));
        if (filter_var($testIp, FILTER_VALIDATE_IP) === false) {
            return $this->displayError($this->trans('Please enter a valid IPv4 or IPv6 address for testing.', [], 'Modules.Psshieldguard.Admin'));
        }

        $geoSettings = $this->getGeoSettings();
        $lookupConfig = [
            'geo_lookup_mode' => (string) $geoSettings['lookup_mode'],
            'geoip_database_path' => (string) $geoSettings['geoip_db_path'],
            'geo_trust_headers' => (int) $geoSettings['trust_headers'] === 1,
        ];

        $trustedProxiesRaw = (string) $this->getContextConfigValue('PSSHIELDGUARD_TRUSTED_PROXIES', '');
        $trustedProxies = array_filter(array_map('trim', explode(',', $trustedProxiesRaw)));
        $resolver = new ClientIpResolver($trustedProxies);
        $currentVisitorIp = $resolver->resolve($_SERVER);
        $headerAllowedForThisIp = $currentVisitorIp !== null && $currentVisitorIp === $testIp;
        if (!$headerAllowedForThisIp) {
            $lookupConfig['geo_trust_headers'] = false;
        }

        $geoService = new GeoSecurity();
        $details = $geoService->resolveCountryDetails($_SERVER, $testIp, $lookupConfig);

        $source = (string) $details['source'];
        $country = $details['country'] ?? null;
        $fromCache = !empty($details['from_cache']);

        $note = '';
        if (!$headerAllowedForThisIp && in_array((string) $geoSettings['lookup_mode'], ['auto', 'header'], true)) {
            $note = $this->trans('Header lookup is only reliable for the current visitor IP. Test forced to MaxMind/no-header path.', [], 'Modules.Psshieldguard.Admin');
        }

        $this->geoLookupTestResult = [
            'ip' => $testIp,
            'country' => $country,
            'source' => $source,
            'source_label' => $this->formatGeoSourceLabel($source),
            'from_cache' => $fromCache,
            'success' => $country !== null,
            'message' => $country !== null
                ? $this->trans('Country resolved successfully.', [], 'Modules.Psshieldguard.Admin')
                : $this->trans('Country could not be resolved with current lookup settings.', [], 'Modules.Psshieldguard.Admin'),
            'note' => $note,
        ];

        return '';
    }

    private function getGeoSettings(): array
    {
        return [
            'mode' => (string) $this->getContextConfigValue('PSSHIELDGUARD_GEO_MODE', 'off'),
            'country_list' => (string) $this->getContextConfigValue('PSSHIELDGUARD_GEO_COUNTRY_LIST', ''),
            'lookup_mode' => (string) $this->getContextConfigValue('PSSHIELDGUARD_GEO_LOOKUP_MODE', 'auto'),
            'geoip_db_path' => (string) $this->getContextConfigValue('PSSHIELDGUARD_GEOIP_DB_PATH', ''),
            'trust_headers' => (int) $this->getContextConfigValue('PSSHIELDGUARD_GEO_TRUST_HEADERS', 1),
        ];
    }

    private function formatGeoSourceLabel(string $source): string
    {
        if ($source === 'header') {
            return $this->trans('Trusted Header', [], 'Modules.Psshieldguard.Admin');
        }

        if ($source === 'maxmind') {
            return $this->trans('MaxMind DB', [], 'Modules.Psshieldguard.Admin');
        }

        if ($source === 'cache') {
            return $this->trans('Cache', [], 'Modules.Psshieldguard.Admin');
        }

        return $this->trans('No source', [], 'Modules.Psshieldguard.Admin');
    }

    /** @param array<string, mixed> $geoSettings */
    private function getGeoStatus(array $geoSettings): array
    {
        $lookupMode = strtolower((string) ($geoSettings['lookup_mode'] ?? 'auto'));
        $customPath = trim((string) ($geoSettings['geoip_db_path'] ?? ''));
        $resolvedPath = $this->resolveGeoDatabasePathForStatus($customPath);
        $hasDbFile = $resolvedPath !== '' && is_file($resolvedPath) && is_readable($resolvedPath);

        $hasGeoIpLibrary = class_exists('\\GeoIp2\\Database\\Reader');
        $psGeolocationEnabled = (bool) Configuration::get('PS_GEOLOCATION_ENABLED');

        $headerAllowed = (int) ($geoSettings['trust_headers'] ?? 1) === 1;
        $headerAvailable = !empty($_SERVER['HTTP_CF_IPCOUNTRY']) || !empty($_SERVER['GEOIP_COUNTRY_CODE']) || !empty($_SERVER['HTTP_X_COUNTRY_CODE']);

        $maxmindRequired = in_array($lookupMode, ['auto', 'maxmind'], true);
        $headerRequired = in_array($lookupMode, ['auto', 'header'], true);

        $isReady = true;
        $messages = [];

        if ($maxmindRequired && !$hasGeoIpLibrary) {
            $isReady = false;
            $messages[] = $this->trans('GeoIP2 library is missing from your PHP vendor stack.', [], 'Modules.Psshieldguard.Admin');
        }

        if ($maxmindRequired && !$hasDbFile) {
            $isReady = false;
            $messages[] = $this->trans('MaxMind database file is not configured or not readable.', [], 'Modules.Psshieldguard.Admin');
        }

        if ($lookupMode === 'header' && !$headerAllowed) {
            $isReady = false;
            $messages[] = $this->trans('Header lookup mode is selected but header trust is disabled.', [], 'Modules.Psshieldguard.Admin');
        }

        if ($headerRequired && $headerAllowed && !$headerAvailable) {
            $messages[] = $this->trans('No country headers detected in this request. Header mode may not resolve countries.', [], 'Modules.Psshieldguard.Admin');
        }

        if (!$psGeolocationEnabled) {
            $messages[] = $this->trans('PrestaShop geolocation appears disabled. For best MaxMind management, enable it in International > Geolocation.', [], 'Modules.Psshieldguard.Admin');
        }

        if ($customPath === '' && !$hasDbFile) {
            $messages[] = $this->trans('Set MaxMind DB path manually or place file at /var/geoip/GeoLite2-Country.mmdb.', [], 'Modules.Psshieldguard.Admin');
        }

        return [
            'ready' => $isReady,
            'lookup_mode' => $lookupMode,
            'db_path' => $resolvedPath,
            'db_exists' => $hasDbFile,
            'library_ok' => $hasGeoIpLibrary,
            'ps_geolocation_enabled' => $psGeolocationEnabled,
            'header_trust_enabled' => $headerAllowed,
            'header_available' => $headerAvailable,
            'messages' => $messages,
        ];
    }

    private function resolveGeoDatabasePathForStatus(string $customPath): string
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
            if ($candidate !== '' && is_file($candidate) && is_readable($candidate)) {
                return $candidate;
            }
        }

        return $customPath;
    }

    private function normalizeCountryList(string $raw): string
    {
        $normalized = $this->parseCountryList($raw);

        return implode(',', $normalized);
    }

    /**
     * @return string[]
     */
    private function parseCountryList(string $raw): array
    {
        $tokens = preg_split('/[\s,;]+/', strtoupper($raw)) ?: [];
        $result = [];
        foreach ($tokens as $token) {
            $candidate = trim($token);
            if ($candidate === '' || preg_match('/^[A-Z]{2}$/', $candidate) !== 1) {
                continue;
            }

            $result[$candidate] = $candidate;
        }

        return array_values($result);
    }

    private function handleIpActionSubmit(): string
    {
        if (!$this->isValidCsrfToken()) {
            return $this->displayError($this->trans('Invalid security token.', [], 'Modules.Psshieldguard.Admin'));
        }

        $ip = trim((string) Tools::getValue('ip_address'));
        $action = trim((string) Tools::getValue('ip_action'));

        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return $this->displayError($this->trans('Invalid IP address.', [], 'Modules.Psshieldguard.Admin'));
        }

        $shopId = $this->getRuntimeShopId();
        $now = date('Y-m-d H:i:s');
        $repository = $this->getRepository();

        $repository->ensureIpRecord($shopId, $ip, $now, (float) $this->getContextConfigValue('PSSHIELDGUARD_BUCKET_CAPACITY', 120), null, '', '/');

        if ($action === 'block') {
            $repository->setIpBlockStatus($shopId, $ip, true, 2, null, 'manual_block', true, $now);

            return $this->displayConfirmation($this->trans('IP blocked successfully.', [], 'Modules.Psshieldguard.Admin'));
        }

        if ($action === 'unblock') {
            $repository->setIpBlockStatus($shopId, $ip, false, 0, null, '', false, $now);

            return $this->displayConfirmation($this->trans('IP unblocked successfully.', [], 'Modules.Psshieldguard.Admin'));
        }

        if ($action === 'whitelist') {
            $repository->setWhitelistStatus($shopId, $ip, true, $now);

            return $this->displayConfirmation($this->trans('IP added to whitelist.', [], 'Modules.Psshieldguard.Admin'));
        }

        if ($action === 'unwhitelist') {
            $repository->setWhitelistStatus($shopId, $ip, false, $now);

            return $this->displayConfirmation($this->trans('IP removed from whitelist.', [], 'Modules.Psshieldguard.Admin'));
        }

        if ($action === 'remove') {
            $repository->deleteIpRecord($shopId, $ip);

            return $this->displayConfirmation($this->trans('IP record removed.', [], 'Modules.Psshieldguard.Admin'));
        }

        return $this->displayError($this->trans('Unsupported action.', [], 'Modules.Psshieldguard.Admin'));
    }

    private function handleBulkActionSubmit(): string
    {
        if (!$this->isValidCsrfToken()) {
            return $this->displayError($this->trans('Invalid security token.', [], 'Modules.Psshieldguard.Admin'));
        }

        $bulkAction = trim((string) Tools::getValue('bulk_action'));
        $selected = Tools::getValue('selected_ips', []);

        if (!is_array($selected) || empty($selected)) {
            return $this->displayError($this->trans('No IP selected.', [], 'Modules.Psshieldguard.Admin'));
        }

        $shopId = $this->getRuntimeShopId();
        $repository = $this->getRepository();
        $now = date('Y-m-d H:i:s');

        foreach ($selected as $ip) {
            $candidate = trim((string) $ip);
            if (filter_var($candidate, FILTER_VALIDATE_IP) === false) {
                continue;
            }

            if ($bulkAction === 'bulk_block') {
                $repository->ensureIpRecord($shopId, $candidate, $now, (float) $this->getContextConfigValue('PSSHIELDGUARD_BUCKET_CAPACITY', 120), null, '', '/');
                $repository->setIpBlockStatus($shopId, $candidate, true, 2, null, 'manual_bulk_block', true, $now);
            } elseif ($bulkAction === 'bulk_unblock') {
                $repository->setIpBlockStatus($shopId, $candidate, false, 0, null, '', false, $now);
            } elseif ($bulkAction === 'bulk_whitelist') {
                $repository->ensureIpRecord($shopId, $candidate, $now, (float) $this->getContextConfigValue('PSSHIELDGUARD_BUCKET_CAPACITY', 120), null, '', '/');
                $repository->setWhitelistStatus($shopId, $candidate, true, $now);
            } elseif ($bulkAction === 'bulk_remove') {
                $repository->deleteIpRecord($shopId, $candidate);
            }
        }

        return $this->displayConfirmation($this->trans('Bulk action completed.', [], 'Modules.Psshieldguard.Admin'));
    }

    private function renderSettingsForm(): string
    {
        $helper = new HelperForm();
        $helper->module = $this;
        $helper->name_controller = $this->name;
        $helper->token = Tools::getAdminTokenLite('AdminModules');
        $helper->currentIndex = AdminController::$currentIndex . '&configure=' . $this->name;
        $helper->submit_action = 'submitPsshieldguardSettings';
        $helper->show_toolbar = false;
        $helper->title = $this->trans('Security Settings', [], 'Modules.Psshieldguard.Admin');
        $helper->fields_value = $this->getSettingsFormValues();

        $fieldsForm = [
            'form' => [
                'legend' => [
                    'title' => $this->trans('Firewall Configuration', [], 'Modules.Psshieldguard.Admin'),
                    'icon' => 'icon-shield',
                ],
                'input' => [
                    [
                        'type' => 'hidden',
                        'name' => 'pssg_token',
                    ],
                    [
                        'type' => 'switch',
                        'name' => 'PSSHIELDGUARD_ENABLED',
                        'label' => $this->trans('Enable Firewall', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Turn module protection on or off without uninstalling the module.', [], 'Modules.Psshieldguard.Admin'),
                        'is_bool' => true,
                        'values' => [
                            ['id' => 'enabled_on', 'value' => 1, 'label' => $this->trans('Yes', [], 'Admin.Global')],
                            ['id' => 'enabled_off', 'value' => 0, 'label' => $this->trans('No', [], 'Admin.Global')],
                        ],
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_WINDOW_SECONDS',
                        'label' => $this->trans('Sliding Window (seconds)', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Time range used to count recent requests from one IP.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_SOFT_WINDOW_LIMIT',
                        'label' => $this->trans('Soft Window Limit', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('If requests reach this value in the window, temporary throttling may start.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_HARD_WINDOW_LIMIT',
                        'label' => $this->trans('Hard Window Limit', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('If requests reach this value in the window, the IP can be blocked.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_BUCKET_CAPACITY',
                        'label' => $this->trans('Token Bucket Capacity', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Maximum burst size allowed for an IP before protection steps begin.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_BUCKET_REFILL_PER_SECOND',
                        'label' => $this->trans('Token Refill / second', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('How quickly request credits are restored for each IP.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_THROTTLE_SECONDS',
                        'label' => $this->trans('Soft Throttle Seconds', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Short temporary delay/block duration used for medium-risk traffic.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_SOFT_BLOCK_MINUTES',
                        'label' => $this->trans('Soft Block (minutes)', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Block duration for moderate threats or first high-rate offenses.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_HARD_BLOCK_MINUTES',
                        'label' => $this->trans('Hard Block (minutes)', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Block duration for severe threats, repeated abuse, or honeypot triggers.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_REPUTATION_DECAY_PER_MINUTE',
                        'label' => $this->trans('Reputation Decay / minute', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('How fast risk score decreases over time for normal behavior.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_REPUTATION_THROTTLE_THRESHOLD',
                        'label' => $this->trans('Reputation Throttle Threshold', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Risk score level where an IP starts receiving throttle actions.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'text',
                        'name' => 'PSSHIELDGUARD_REPUTATION_BLOCK_THRESHOLD',
                        'label' => $this->trans('Reputation Block Threshold', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Risk score level where an IP is automatically blocked.', [], 'Modules.Psshieldguard.Admin'),
                    ],
                    [
                        'type' => 'switch',
                        'name' => 'PSSHIELDGUARD_BOT_DETECTION_ENABLED',
                        'label' => $this->trans('Enable Bot Detection', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Detect suspicious clients by user-agent and request-header behavior.', [], 'Modules.Psshieldguard.Admin'),
                        'is_bool' => true,
                        'values' => [
                            ['id' => 'bot_on', 'value' => 1, 'label' => $this->trans('Yes', [], 'Admin.Global')],
                            ['id' => 'bot_off', 'value' => 0, 'label' => $this->trans('No', [], 'Admin.Global')],
                        ],
                    ],
                    [
                        'type' => 'switch',
                        'name' => 'PSSHIELDGUARD_PATTERN_DETECTION_ENABLED',
                        'label' => $this->trans('Enable Pattern Detection', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Scan URLs and query strings for known attack signatures.', [], 'Modules.Psshieldguard.Admin'),
                        'is_bool' => true,
                        'values' => [
                            ['id' => 'pattern_on', 'value' => 1, 'label' => $this->trans('Yes', [], 'Admin.Global')],
                            ['id' => 'pattern_off', 'value' => 0, 'label' => $this->trans('No', [], 'Admin.Global')],
                        ],
                    ],
                    [
                        'type' => 'switch',
                        'name' => 'PSSHIELDGUARD_HONEYPOT_ENABLED',
                        'label' => $this->trans('Enable Honeypot Detection', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Flag high-risk probes to hidden/trap endpoints such as .env or .git.', [], 'Modules.Psshieldguard.Admin'),
                        'is_bool' => true,
                        'values' => [
                            ['id' => 'honeypot_on', 'value' => 1, 'label' => $this->trans('Yes', [], 'Admin.Global')],
                            ['id' => 'honeypot_off', 'value' => 0, 'label' => $this->trans('No', [], 'Admin.Global')],
                        ],
                    ],
                    [
                        'type' => 'switch',
                        'name' => 'PSSHIELDGUARD_LOGIN_PROTECTION_ENABLED',
                        'label' => $this->trans('Enable Login Protection', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Apply extra penalties for abusive login and admin endpoint access.', [], 'Modules.Psshieldguard.Admin'),
                        'is_bool' => true,
                        'values' => [
                            ['id' => 'login_on', 'value' => 1, 'label' => $this->trans('Yes', [], 'Admin.Global')],
                            ['id' => 'login_off', 'value' => 0, 'label' => $this->trans('No', [], 'Admin.Global')],
                        ],
                    ],
                    [
                        'type' => 'switch',
                        'name' => 'PSSHIELDGUARD_LOG_REQUESTS',
                        'label' => $this->trans('Log Request Events', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Store request-level events for analytics. Disable on very high traffic if needed.', [], 'Modules.Psshieldguard.Admin'),
                        'is_bool' => true,
                        'values' => [
                            ['id' => 'log_on', 'value' => 1, 'label' => $this->trans('Yes', [], 'Admin.Global')],
                            ['id' => 'log_off', 'value' => 0, 'label' => $this->trans('No', [], 'Admin.Global')],
                        ],
                    ],
                    [
                        'type' => 'textarea',
                        'name' => 'PSSHIELDGUARD_TRUSTED_PROXIES',
                        'label' => $this->trans('Trusted Proxy IPs (comma-separated)', [], 'Modules.Psshieldguard.Admin'),
                        'hint' => $this->trans('Only for your own reverse proxies/load balancers. Required for safe X-Forwarded-For usage.', [], 'Modules.Psshieldguard.Admin'),
                        'rows' => 2,
                        'cols' => 40,
                    ],
                ],
                'submit' => [
                    'title' => $this->trans('Save', [], 'Admin.Actions'),
                    'class' => 'btn btn-primary',
                ],
            ],
        ];

        return $helper->generateForm([$fieldsForm]);
    }

    private function getSettingsFormValues(): array
    {
        $values = [];
        foreach (array_keys(self::CONFIG_DEFAULTS) as $key) {
            $values[$key] = $this->getContextConfigValue($key, self::CONFIG_DEFAULTS[$key]);
        }
        $values['pssg_token'] = $this->getCsrfToken();

        return $values;
    }

    private function getCsrfToken(): string
    {
        return Tools::getAdminTokenLite('AdminModules');
    }

    private function isValidCsrfToken(): bool
    {
        $token = (string) Tools::getValue('pssg_token');

        return $token !== '' && hash_equals($this->getCsrfToken(), $token);
    }

    private function getModuleLink(): string
    {
        return AdminController::$currentIndex . '&configure=' . $this->name . '&token=' . Tools::getAdminTokenLite('AdminModules');
    }

    private function renderDeniedResponse(int $statusCode, int $retryAfter, string $reason): void
    {
        http_response_code($statusCode);
        if ($retryAfter > 0) {
            header('Retry-After: ' . $retryAfter);
        }

        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        header('Pragma: no-cache');
        header('Content-Type: text/html; charset=utf-8');

        $this->context->smarty->assign([
            'status_code' => $statusCode,
            'reason' => $reason,
            'retry_after' => $retryAfter,
            'message' => $this->trans('Access has been temporarily restricted by the site firewall.', [], 'Modules.Psshieldguard.Front'),
        ]);

        exit($this->display(__FILE__, 'views/templates/front/blocked.tpl'));
    }

    /**
     * @param mixed $data
     */
    private function encodeJsonArray($data): string
    {
        if (!is_array($data)) {
            return '[]';
        }

        $json = json_encode($data);

        return is_string($json) ? $json : '[]';
    }
}
