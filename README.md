# PS Shield Guard: free firewall module for PrestaShop 8 and 9

Firewall module for PrestaShop 8 and 9: blocks scanners and bots, limits request rates step by step and shows what was stopped. Tested on PrestaShop 9.2.2.

## Key Features

- Token-bucket + sliding-window rate limiting
- Progressive enforcement: monitor -> throttle -> block
- Reputation scoring with time decay
- Bot detection (curl, python requests, sqlmap, nikto, nmap, masscan, etc.)
- Attack pattern scanner (`../`, `union select`, `<script>`, `.env`, `wp-admin`, `.git/config`)
- Honeypot endpoint detection
- Geo mode (off / allowlist / blocklist / throttle list)
- Multishop-aware settings with scope support (shop/group/all shops)
- Security event logging and analytics dashboard
- Advanced IP management with bulk actions

## Architecture

```text
psshieldguard/
  psshieldguard.php
  controllers/
    admin/AdminPsshieldguardDashboardController.php
    front/blocked.php
  sql/
    install.sql
    uninstall.sql
  src/
    Repository/SecurityRepository.php
    Service/
      SecurityGateway.php
      ClientIpResolver.php
      RateLimiter.php
      ReputationManager.php
      BotDetector.php
      AttackPatternScanner.php
      GeoSecurity.php
      EventLogger.php
  views/
    css/admin.css
    js/admin.js
    templates/admin/configure.tpl
    templates/front/blocked.tpl
```

## Install

1. Download `psshieldguard-2.0.1.zip` from the [latest release](https://github.com/iamshoaibktk/psshieldguard/releases/latest)
2. Upload it in Modules > Module Manager > Upload a module
3. Open Configure and tune thresholds for your traffic profile

## Database Tables

- `psshieldguard_ip`
- `psshieldguard_reputation`
- `psshieldguard_events`
- `psshieldguard_settings`

## Notes

- Module hook: `actionDispatcherBefore` (pre-controller enforcement)
- Block response: HTTP `403`
- Throttle response: HTTP `429`
- Dashboard charts use Chart.js when available in Back Office assets

## Changelog

**2.0.1**
- The attack scanner also checks the decoded address, so encoded attacks such as `union%20select`, `%3Cscript` and `..%2f` are caught

## Support

Questions, help with installation or a custom PrestaShop module: iamshoaibktk@gmail.com, [WhatsApp +92 345 9016286](https://wa.me/923459016286) or [Fiverr](https://www.fiverr.com/shoaibktk). For bugs, open an issue in this repository.

More free modules and themes: https://github.com/iamshoaibktk
