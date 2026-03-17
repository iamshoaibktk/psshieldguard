<?php
/**
 * Main request inspection gateway for PS Shield Guard.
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

use Psshieldguard\Repository\SecurityRepository;

class SecurityGateway
{
    private SecurityRepository $repository;
    private ClientIpResolver $ipResolver;
    private RateLimiter $rateLimiter;
    private ReputationManager $reputationManager;
    private BotDetector $botDetector;
    private GeoSecurity $geoSecurity;
    private AttackPatternScanner $attackScanner;
    private EventLogger $eventLogger;

    public function __construct(
        SecurityRepository $repository,
        ClientIpResolver $ipResolver,
        RateLimiter $rateLimiter,
        ReputationManager $reputationManager,
        BotDetector $botDetector,
        GeoSecurity $geoSecurity,
        AttackPatternScanner $attackScanner,
        EventLogger $eventLogger
    ) {
        $this->repository = $repository;
        $this->ipResolver = $ipResolver;
        $this->rateLimiter = $rateLimiter;
        $this->reputationManager = $reputationManager;
        $this->botDetector = $botDetector;
        $this->geoSecurity = $geoSecurity;
        $this->attackScanner = $attackScanner;
        $this->eventLogger = $eventLogger;
    }

    /**
     * @param array<string, mixed> $server
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    public function inspect(array $server, int $shopId, array $config): array
    {
        $ipAddress = $this->ipResolver->resolve($server);
        if ($ipAddress === null) {
            return $this->allowDecision();
        }

        $nowTs = time();
        $now = date('Y-m-d H:i:s', $nowTs);
        $requestUri = substr((string) ($server['REQUEST_URI'] ?? '/'), 0, 255);
        $queryString = (string) ($server['QUERY_STRING'] ?? '');
        $method = strtoupper((string) ($server['REQUEST_METHOD'] ?? 'GET'));
        $userAgent = substr((string) ($server['HTTP_USER_AGENT'] ?? ''), 0, 255);

        $cacheBlockKey = 'pssg_block_' . $shopId . '_' . md5($ipAddress);
        if (\Cache::isStored($cacheBlockKey)) {
            $blockedUntilTs = (int) \Cache::retrieve($cacheBlockKey);
            if ($blockedUntilTs === 0 || $blockedUntilTs > $nowTs) {
                return [
                    'action' => 'block',
                    'status_code' => 403,
                    'reason' => 'cache_blocked',
                    'retry_after' => max(0, $blockedUntilTs - $nowTs),
                ];
            }
        }

        $countryIso = $this->geoSecurity->resolveCountryIso($server, $ipAddress, $config);
        $ipRow = $this->repository->ensureIpRecord(
            $shopId,
            $ipAddress,
            $now,
            (float) ($config['bucket_capacity'] ?? 120.0),
            $countryIso,
            $userAgent,
            $requestUri
        );

        if (empty($ipRow)) {
            return $this->allowDecision();
        }

        if ((int) ($ipRow['is_blocked'] ?? 0) === 1) {
            $isManual = (int) ($ipRow['is_manual'] ?? 0) === 1;
            $blockedUntil = !empty($ipRow['blocked_until']) ? strtotime((string) $ipRow['blocked_until']) : 0;

            if ($isManual || $blockedUntil === 0 || $blockedUntil > $nowTs) {
                $this->repository->incrementBlockedRequests($shopId, $ipAddress);

                return [
                    'action' => 'block',
                    'status_code' => 403,
                    'reason' => 'already_blocked',
                    'retry_after' => max(0, $blockedUntil - $nowTs),
                ];
            }

            $this->repository->setIpBlockStatus($shopId, $ipAddress, false, 0, null, '', false, $now);
            \Cache::store($cacheBlockKey, 0);
        }

        $rate = $this->rateLimiter->evaluate($ipRow, $nowTs, $config);

        $state = [
            'total_requests' => ((int) ($ipRow['total_requests'] ?? 0)) + 1,
            'window_hits' => (int) $rate['window_hits'],
            'window_started_at' => (string) $rate['window_started_at'],
            'bucket_tokens' => (float) $rate['bucket_tokens'],
            'bucket_updated_at' => (string) $rate['bucket_updated_at'],
            'last_request_at' => $now,
            'last_user_agent' => $userAgent,
            'last_url' => $requestUri,
            'country_iso' => $countryIso,
            'updated_at' => $now,
        ];
        $this->repository->updateIpRuntimeState($shopId, $ipAddress, $state);

        if ((int) ($ipRow['is_whitelisted'] ?? 0) === 1) {
            if (!empty($config['log_requests'])) {
                $this->logEvent($shopId, $ipAddress, 'REQUEST', 0, $requestUri, $method, $userAgent, $countryIso, null, 'allow', 0, $now);
            }

            return $this->allowDecision();
        }

        $bot = !empty($config['bot_detection_enabled']) ? $this->botDetector->detect($userAgent, $server) : [
            'is_bot' => false,
            'score' => 0.0,
            'reasons' => [],
        ];
        $scan = !empty($config['pattern_detection_enabled']) ? $this->attackScanner->scan($requestUri, $queryString) : [
            'matches' => [],
            'honeypot' => false,
            'score' => 0.0,
        ];
        if (empty($config['honeypot_enabled'])) {
            $scan['honeypot'] = false;
        }

        $geoMode = (string) ($config['geo_mode'] ?? 'off');
        $geoList = array_filter(array_map('trim', explode(',', (string) ($config['geo_country_list'] ?? ''))));
        $geo = $this->geoSecurity->evaluate($countryIso, $geoMode, $geoList);

        $isLoginEndpoint = strpos(strtolower($requestUri), 'authentication') !== false
            || strpos(strtolower($requestUri), 'login') !== false
            || strpos(strtolower($requestUri), 'admin') !== false;
        $loginAbuse = !empty($config['login_protection_enabled'])
            && $isLoginEndpoint
            && (($rate['is_throttled'] ?? false) || ($rate['is_blocked'] ?? false));

        $penalty = (float) ($rate['penalty'] ?? 0);
        if (!empty($bot['is_bot'])) {
            $penalty += (float) $bot['score'];
        }
        $penalty += (float) $scan['score'];
        $penalty += (float) $geo['penalty'];
        if ($loginAbuse) {
            $penalty += 18;
        }

        $repRow = $this->repository->getReputation($shopId, $ipAddress);
        $rep = $this->reputationManager->update($repRow, $penalty, $nowTs, $config);

        $repSave = $rep['row'];
        if (!empty($bot['is_bot'])) {
            ++$repSave['bot_hits'];
            $this->logEvent($shopId, $ipAddress, 'BOT_DETECTED', 2, $requestUri, $method, $userAgent, $countryIso, implode(',', $bot['reasons']), 'monitor', (float) $bot['score'], $now);
        }

        foreach ($scan['matches'] as $match) {
            ++$repSave['attack_hits'];
            $this->logEvent($shopId, $ipAddress, 'ATTACK_PATTERN', 3, $requestUri, $method, $userAgent, $countryIso, (string) $match, 'monitor', 18, $now);
        }

        if (!empty($scan['honeypot'])) {
            ++$repSave['honeypot_hits'];
            $this->logEvent($shopId, $ipAddress, 'HONEYPOT_TRIGGER', 3, $requestUri, $method, $userAgent, $countryIso, 'honeypot', 'block', 60, $now);
        }

        if ($loginAbuse) {
            ++$repSave['login_abuse_hits'];
            $this->logEvent($shopId, $ipAddress, 'LOGIN_ABUSE', 2, $requestUri, $method, $userAgent, $countryIso, 'login', 'throttle', 18, $now);
        }

        if (!empty($config['log_requests'])) {
            $this->logEvent($shopId, $ipAddress, 'REQUEST', 0, $requestUri, $method, $userAgent, $countryIso, null, 'allow', 0, $now);
        }

        $this->repository->saveReputation($shopId, $ipAddress, $repSave, $now);

        $action = 'allow';
        $reason = 'clean';
        $statusCode = 200;
        $retryAfter = 0;

        $forceBlock = !empty($scan['honeypot'])
            || (($rate['is_blocked'] ?? false) === true)
            || ($geo['action'] === 'block')
            || ($rep['action'] === 'block');

        $forceThrottle = !$forceBlock && (
            (($rate['is_throttled'] ?? false) === true)
            || ($geo['action'] === 'throttle')
            || ($rep['action'] === 'throttle')
        );

        if ($forceBlock) {
            $duration = max(1, (int) ($config['hard_block_minutes'] ?? 240));
            if (!(($rate['is_blocked'] ?? false) === true) && empty($scan['honeypot'])) {
                $duration = max(1, (int) ($config['soft_block_minutes'] ?? 30));
            }

            $blockedUntil = date('Y-m-d H:i:s', $nowTs + ($duration * 60));
            $reason = !empty($scan['honeypot']) ? 'honeypot' : (string) ($rate['reason'] ?? 'reputation_block');

            $this->repository->setIpBlockStatus($shopId, $ipAddress, true, 2, $blockedUntil, $reason, false, $now);
            $this->repository->incrementBlockedRequests($shopId, $ipAddress);
            \Cache::store($cacheBlockKey, strtotime($blockedUntil));

            $this->logEvent($shopId, $ipAddress, 'BLOCK', 3, $requestUri, $method, $userAgent, $countryIso, null, 'block', 0, $now);

            $action = 'block';
            $statusCode = 403;
            $retryAfter = $duration * 60;
        } elseif ($forceThrottle) {
            $throttleSeconds = max(5, (int) ($config['throttle_seconds'] ?? 20));
            $blockedUntil = date('Y-m-d H:i:s', $nowTs + $throttleSeconds);

            $this->repository->setIpBlockStatus($shopId, $ipAddress, true, 1, $blockedUntil, 'throttle', false, $now);
            $this->repository->incrementBlockedRequests($shopId, $ipAddress);
            \Cache::store($cacheBlockKey, strtotime($blockedUntil));

            $this->logEvent($shopId, $ipAddress, 'THROTTLE', 2, $requestUri, $method, $userAgent, $countryIso, null, 'throttle', 0, $now);

            $action = 'throttle';
            $reason = 'throttle';
            $statusCode = 429;
            $retryAfter = $throttleSeconds;
        }

        return [
            'action' => $action,
            'status_code' => $statusCode,
            'reason' => $reason,
            'retry_after' => $retryAfter,
            'ip' => $ipAddress,
        ];
    }

    private function allowDecision(): array
    {
        return [
            'action' => 'allow',
            'status_code' => 200,
            'reason' => 'allow',
            'retry_after' => 0,
        ];
    }

    private function logEvent(
        int $shopId,
        string $ipAddress,
        string $eventType,
        int $threatLevel,
        string $requestUri,
        string $method,
        string $userAgent,
        ?string $countryIso,
        ?string $patternKey,
        string $actionTaken,
        float $scoreDelta,
        string $createdAt
    ): void {
        $this->eventLogger->log([
            'id_shop' => $shopId,
            'ip_address' => $ipAddress,
            'event_type' => $eventType,
            'threat_level' => $threatLevel,
            'request_uri' => $requestUri,
            'http_method' => $method,
            'user_agent' => $userAgent,
            'country_iso' => $countryIso,
            'pattern_key' => $patternKey,
            'action_taken' => $actionTaken,
            'score_delta' => $scoreDelta,
            'created_at' => $createdAt,
        ]);
    }
}
