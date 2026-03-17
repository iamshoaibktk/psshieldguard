<?php
/**
 * Sliding-window and token-bucket rate limiter.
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

class RateLimiter
{
    /**
     * @param array<string, mixed> $ipRow
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    public function evaluate(array $ipRow, int $nowTs, array $config): array
    {
        $capacity = max(1.0, (float) ($config['bucket_capacity'] ?? 120.0));
        $refillRate = max(0.05, (float) ($config['bucket_refill_per_second'] ?? 2.0));
        $windowSeconds = max(5, (int) ($config['window_seconds'] ?? 60));
        $softWindowLimit = max(5, (int) ($config['soft_window_limit'] ?? 80));
        $hardWindowLimit = max($softWindowLimit + 1, (int) ($config['hard_window_limit'] ?? 180));

        $bucketTokens = isset($ipRow['bucket_tokens']) ? (float) $ipRow['bucket_tokens'] : $capacity;
        $bucketUpdatedAt = !empty($ipRow['bucket_updated_at']) ? strtotime((string) $ipRow['bucket_updated_at']) : $nowTs;
        $elapsed = max(0, $nowTs - (int) $bucketUpdatedAt);

        $bucketTokens = min($capacity, $bucketTokens + ($elapsed * $refillRate));
        $bucketTokens -= 1.0;

        $windowStartedAt = !empty($ipRow['window_started_at']) ? strtotime((string) $ipRow['window_started_at']) : $nowTs;
        $windowHits = isset($ipRow['window_hits']) ? (int) $ipRow['window_hits'] : 0;

        if (($nowTs - (int) $windowStartedAt) >= $windowSeconds) {
            $windowStartedAt = $nowTs;
            $windowHits = 1;
        } else {
            ++$windowHits;
        }

        $isBlocked = false;
        $isThrottled = false;
        $penalty = 0.0;
        $reason = 'monitor';

        if ($windowHits >= $hardWindowLimit || $bucketTokens < -5.0) {
            $isBlocked = true;
            $penalty = 35;
            $reason = 'rate_limit_hard';
        } elseif ($windowHits >= $softWindowLimit || $bucketTokens < 0.0) {
            $isThrottled = true;
            $penalty = 15;
            $reason = 'rate_limit_soft';
        }

        return [
            'is_blocked' => $isBlocked,
            'is_throttled' => $isThrottled,
            'penalty' => $penalty,
            'reason' => $reason,
            'window_hits' => $windowHits,
            'window_started_at' => date('Y-m-d H:i:s', (int) $windowStartedAt),
            'bucket_tokens' => round($bucketTokens, 4),
            'bucket_updated_at' => date('Y-m-d H:i:s', $nowTs),
        ];
    }
}
