<div class="psshieldguard-dashboard">
  <div class="psshieldguard-headline">
    <h2>PS Shield Guard</h2>
    <p>Traffic monitor and malicious IP firewall for PrestaShop 8+</p>
  </div>

  <div class="psshieldguard-stats">
    <div class="psshieldguard-card">
      <span>Total IPs</span>
      <strong>{$stats.total_ips|intval}</strong>
    </div>
    <div class="psshieldguard-card">
      <span>Blocked IPs</span>
      <strong>{$stats.blocked_ips|intval}</strong>
    </div>
    <div class="psshieldguard-card">
      <span>Whitelisted IPs</span>
      <strong>{$stats.whitelisted_ips|intval}</strong>
    </div>
  </div>

  <div class="psshieldguard-glass">
    <h3>Protection Settings</h3>
    <form method="post" action="{$module_link|escape:'htmlall':'UTF-8'}" class="psshieldguard-grid-form">
      <input type="hidden" name="submitPsshieldguardSettings" value="1">

      <label>
        Module Status
        <select name="PSSHIELDGUARD_ENABLED">
          <option value="1" {if $enabled}selected{/if}>Enabled</option>
          <option value="0" {if !$enabled}selected{/if}>Disabled</option>
        </select>
      </label>

      <label>
        Detection Window (seconds)
        <input type="number" min="5" name="PSSHIELDGUARD_WINDOW_SECONDS" value="{$window_seconds|intval}">
      </label>

      <label>
        Max Requests Per Window
        <input type="number" min="10" name="PSSHIELDGUARD_MAX_REQUESTS" value="{$max_requests|intval}">
      </label>

      <label>
        Auto Ban Duration (minutes)
        <input type="number" min="1" name="PSSHIELDGUARD_BAN_MINUTES" value="{$ban_minutes|intval}">
      </label>

      <button type="submit" class="btn btn-primary">Save Settings</button>
    </form>
  </div>

  <div class="psshieldguard-glass">
    <h3>Manual IP Action</h3>
    <form method="post" action="{$module_link|escape:'htmlall':'UTF-8'}" class="psshieldguard-grid-form psshieldguard-manual-form">
      <input type="hidden" name="submitPsshieldguardAction" value="1">
      <label>
        IP Address
        <input type="text" name="ip_address" placeholder="e.g. 203.0.113.9" required>
      </label>
      <label>
        Action
        <select name="ip_action">
          <option value="block">Block</option>
          <option value="unblock">Unblock</option>
          <option value="whitelist">Whitelist</option>
          <option value="unwhitelist">Remove Whitelist</option>
        </select>
      </label>
      <button type="submit" class="btn btn-default">Apply</button>
    </form>
  </div>

  <div class="psshieldguard-glass">
    <h3>IP Activity</h3>
    <div class="table-responsive">
      <table class="table psshieldguard-table">
        <thead>
          <tr>
            <th>IP Address</th>
            <th>Total Visits</th>
            <th>Window Hits</th>
            <th>Last Visit</th>
            <th>Status</th>
            <th>Reason</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          {if $ip_rows|@count}
            {foreach from=$ip_rows item=row}
              <tr>
                <td><code>{$row.ip_address|escape:'htmlall':'UTF-8'}</code></td>
                <td>{$row.total_requests|intval}</td>
                <td>{$row.window_requests|intval}</td>
                <td>{if $row.last_request_at}{$row.last_request_at|escape:'htmlall':'UTF-8'}{else}-{/if}</td>
                <td>
                  {if $row.is_whitelisted}
                    <span class="label label-success">Whitelisted</span>
                  {elseif $row.is_blocked}
                    <span class="label label-danger">Blocked</span>
                  {else}
                    <span class="label label-default">Active</span>
                  {/if}
                </td>
                <td>{if $row.blocked_reason}{$row.blocked_reason|escape:'htmlall':'UTF-8'}{else}-{/if}</td>
                <td class="psshieldguard-actions">
                  <form method="post" action="{$module_link|escape:'htmlall':'UTF-8'}">
                    <input type="hidden" name="submitPsshieldguardAction" value="1">
                    <input type="hidden" name="ip_address" value="{$row.ip_address|escape:'htmlall':'UTF-8'}">
                    {if $row.is_blocked}
                      <input type="hidden" name="ip_action" value="unblock">
                      <button type="submit" class="btn btn-xs btn-success">Unblock</button>
                    {else}
                      <input type="hidden" name="ip_action" value="block">
                      <button type="submit" class="btn btn-xs btn-danger">Block</button>
                    {/if}
                  </form>

                  <form method="post" action="{$module_link|escape:'htmlall':'UTF-8'}">
                    <input type="hidden" name="submitPsshieldguardAction" value="1">
                    <input type="hidden" name="ip_address" value="{$row.ip_address|escape:'htmlall':'UTF-8'}">
                    {if $row.is_whitelisted}
                      <input type="hidden" name="ip_action" value="unwhitelist">
                      <button type="submit" class="btn btn-xs btn-warning">Unwhitelist</button>
                    {else}
                      <input type="hidden" name="ip_action" value="whitelist">
                      <button type="submit" class="btn btn-xs btn-info">Whitelist</button>
                    {/if}
                  </form>
                </td>
              </tr>
            {/foreach}
          {else}
            <tr>
              <td colspan="7">No traffic data captured yet.</td>
            </tr>
          {/if}
        </tbody>
      </table>
    </div>
  </div>
</div>

<style>
.psshieldguard-dashboard {
  --glass-bg: rgba(255, 255, 255, 0.25);
  --glass-border: rgba(255, 255, 255, 0.55);
  --surface: linear-gradient(130deg, #d7f8ff 0%, #dfe8ff 45%, #ffe5ec 100%);
  --text: #213047;
  padding: 20px;
  border-radius: 18px;
  background: var(--surface);
  color: var(--text);
}
.psshieldguard-headline h2 {
  margin: 0;
  font-weight: 700;
  letter-spacing: 0.2px;
}
.psshieldguard-headline p {
  margin: 4px 0 16px;
  opacity: 0.85;
}
.psshieldguard-stats {
  display: grid;
  grid-template-columns: repeat(3, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}
.psshieldguard-card,
.psshieldguard-glass {
  background: var(--glass-bg);
  border: 1px solid var(--glass-border);
  box-shadow: 0 8px 24px rgba(26, 44, 74, 0.12);
  border-radius: 14px;
  backdrop-filter: blur(9px);
  -webkit-backdrop-filter: blur(9px);
}
.psshieldguard-card {
  padding: 14px;
}
.psshieldguard-card span {
  display: block;
  font-size: 12px;
  opacity: 0.75;
}
.psshieldguard-card strong {
  font-size: 26px;
  line-height: 1;
}
.psshieldguard-glass {
  margin-top: 14px;
  padding: 16px;
}
.psshieldguard-grid-form {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 10px;
  align-items: end;
}
.psshieldguard-grid-form label {
  display: flex;
  flex-direction: column;
  font-weight: 600;
  gap: 6px;
}
.psshieldguard-grid-form input,
.psshieldguard-grid-form select {
  width: 100%;
}
.psshieldguard-manual-form {
  grid-template-columns: 2fr 1fr auto;
}
.psshieldguard-table {
  margin-top: 10px;
  background: rgba(255, 255, 255, 0.38);
}
.psshieldguard-actions {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}
@media (max-width: 900px) {
  .psshieldguard-stats {
    grid-template-columns: 1fr;
  }
  .psshieldguard-manual-form {
    grid-template-columns: 1fr;
  }
}
</style>
