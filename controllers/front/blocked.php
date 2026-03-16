<?php

declare(strict_types=1);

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
            'message' => $this->module->trans('Access has been temporarily restricted by the site firewall.', [], 'Modules.Psshieldguard.Front'),
        ]);

        $this->setTemplate('module:psshieldguard/views/templates/front/blocked.tpl');
    }
}
