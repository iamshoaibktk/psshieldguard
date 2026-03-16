<?php

declare(strict_types=1);

class AdminPsshieldguardDashboardController extends ModuleAdminController
{
    public function __construct()
    {
        $this->bootstrap = true;
        parent::__construct();
    }

    public function initContent(): void
    {
        parent::initContent();

        Tools::redirectAdmin($this->context->link->getAdminLink('AdminModules', true, [], [
            'configure' => 'psshieldguard',
        ]));
    }
}
