<?php
/**
 * Reputation score management service.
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

class ReputationManager
{
    /**
     * @param array<string, mixed>|null $reputationRow
     * @param array<string, mixed> $config
     *
     * @return array{score: float, action: string, row: array<string, mixed>}
     */
    public function update(?array $reputationRow, float $penalty, int $nowTs, array $config): array
    {
        $decayPerMinute = max(0.01, (float) ($config['reputation_decay_per_minute'] ?? 0.8));
        $throttleThreshold = max(1.0, (float) ($config['reputation_throttle_threshold'] ?? 45));
        $blockThreshold = max($throttleThreshold + 1, (float) ($config['reputation_block_threshold'] ?? 85));

        $score = $reputationRow !== null ? (float) ($reputationRow['score'] ?? 0) : 0.0;
        $lastDecayAt = $reputationRow !== null && !empty($reputationRow['last_decay_at'])
            ? strtotime((string) $reputationRow['last_decay_at'])
            : $nowTs;

        $elapsedMinutes = max(0, ($nowTs - (int) $lastDecayAt) / 60);
        if ($elapsedMinutes > 0) {
            $score = max(0.0, $score - ($elapsedMinutes * $decayPerMinute));
        }

        $score = min(1000.0, $score + max(0.0, $penalty));

        $action = 'monitor';
        if ($score >= $blockThreshold) {
            $action = 'block';
        } elseif ($score >= $throttleThreshold) {
            $action = 'throttle';
        }

        $row = [
            'score' => round($score, 2),
            'last_decay_at' => date('Y-m-d H:i:s', $nowTs),
            'last_event_at' => date('Y-m-d H:i:s', $nowTs),
            'throttle_count' => (int) ($reputationRow['throttle_count'] ?? 0),
            'block_count' => (int) ($reputationRow['block_count'] ?? 0),
            'bot_hits' => (int) ($reputationRow['bot_hits'] ?? 0),
            'attack_hits' => (int) ($reputationRow['attack_hits'] ?? 0),
            'honeypot_hits' => (int) ($reputationRow['honeypot_hits'] ?? 0),
            'login_abuse_hits' => (int) ($reputationRow['login_abuse_hits'] ?? 0),
        ];

        if ($action === 'throttle') {
            ++$row['throttle_count'];
        }
        if ($action === 'block') {
            ++$row['block_count'];
        }

        return [
            'score' => (float) $row['score'],
            'action' => $action,
            'row' => $row,
        ];
    }
}
