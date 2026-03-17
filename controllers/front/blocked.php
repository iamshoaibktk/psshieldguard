<?php
/**
 * PS Shield Guard blocked front controller.
 *
 * @author    Prestashopai
 * @copyright 2026 Prestashopai
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License (AFL 3.0)
 */

declare(strict_types=1);

if (!defined('_PS_VERSION_')) {
    exit;
}

class PsshieldguardBlockedModuleFrontController extends ModuleFrontController
{
    public function initContent(): void
    {
        parent::initContent();

        $statusCode = (int) Tools::getValue('status_code', 403);
        $retryAfter = (int) Tools::getValue('retry_after', 0);
        $reason = (string) Tools::getValue('reason', 'blocked');

        http_response_code($statusCode);
        if ($retryAfter > 0) {
            header('Retry-After: ' . $retryAfter);
        }

        $this->context->smarty->assign([
            'status_code' => $statusCode,
            'retry_after' => $retryAfter,
            'reason' => $reason,
            'message' => $this->trans('Access has been temporarily restricted by the site firewall.', [], 'Modules.Psshieldguard.Front'),
        ]);

        $this->setTemplate('module:psshieldguard/views/templates/front/blocked.tpl');
    }
}
