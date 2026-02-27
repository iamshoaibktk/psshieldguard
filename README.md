# PS Shield Guard

PrestaShop 8+ module to reduce intermittent gateway timeout pressure from abusive traffic.

## Features

- Tracks per-IP visit totals and current request burst window
- Auto-blocks IPs exceeding threshold rules
- Manual block/unblock from back-office module configuration
- Whitelist support for safe IPs
- Dashboard with glass-style UI cards and IP table

## Install

1. Place `psshieldguard` under `/modules`
2. In Back Office, go to `Modules > Module Manager`
3. Find `PS Shield Guard` and click `Install`
4. Open module `Configure` and tune thresholds

## Suggested baseline

- Detection Window: `60`
- Max Requests per Window: `180`
- Auto Ban Duration: `120`

Adjust values per server capacity and normal traffic profile.
