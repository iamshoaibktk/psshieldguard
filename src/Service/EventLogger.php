<?php
/**
 * Buffered security event logger.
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

class EventLogger
{
    /** @var array<int, array<string, mixed>> */
    private static array $buffer = [];

    private static bool $shutdownRegistered = false;

    private SecurityRepository $repository;

    public function __construct(SecurityRepository $repository)
    {
        $this->repository = $repository;

        if (!self::$shutdownRegistered) {
            self::$shutdownRegistered = true;
            register_shutdown_function([$this, 'flush']);
        }
    }

    /** @param array<string, mixed> $event */
    public function log(array $event): void
    {
        self::$buffer[] = $event;

        if (count(self::$buffer) >= 25) {
            $this->flush();
        }
    }

    public function flush(): void
    {
        if (empty(self::$buffer)) {
            return;
        }

        $events = self::$buffer;
        self::$buffer = [];
        $this->repository->insertEvents($events);
    }
}
