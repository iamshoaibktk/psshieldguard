# PS Shield Guard (PrestaShop 8+)

Enterprise-grade security firewall module for PrestaShop 8+, focused on bot mitigation, progressive rate limiting, and threat analytics.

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

1. Copy module folder into `/modules/psshieldguard`
2. Install from Back Office -> Module Manager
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
