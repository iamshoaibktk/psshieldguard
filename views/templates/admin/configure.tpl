{*
* PS Shield Guard module template.
*
* @author    Prestashopai
* @copyright 2026 Prestashopai
* @license   https://opensource.org/licenses/AFL-3.0 Academic Free License (AFL 3.0)
*}

<div class="pssg-wrap panel">
  <div class="pssg-header">
    <div>
      <h2><i class="icon-shield"></i> {l s='PS Shield Guard' d='Modules.Psshieldguard.Admin'}</h2>
      <p class="text-muted">{l s='Enterprise firewall dashboard for PrestaShop 8+' d='Modules.Psshieldguard.Admin'}</p>
    </div>
    <span class="label label-info">{$scope_label|escape:'htmlall':'UTF-8'}</span>
  </div>

  <div class="row pssg-cards">
    <div class="col-lg-2 col-md-4 col-sm-6">
      <div class="pssg-card card-blue">
        <i class="icon-line-chart"></i>
        <div>
          <span>{l s='Total Requests' d='Modules.Psshieldguard.Admin'}</span>
          <strong>{$stats.total_requests|intval}</strong>
        </div>
      </div>
    </div>
    <div class="col-lg-2 col-md-4 col-sm-6">
      <div class="pssg-card card-red">
        <i class="icon-ban"></i>
        <div>
          <span>{l s='Blocked Requests' d='Modules.Psshieldguard.Admin'}</span>
          <strong>{$stats.blocked_requests|intval}</strong>
        </div>
      </div>
    </div>
    <div class="col-lg-2 col-md-4 col-sm-6">
      <div class="pssg-card card-orange">
        <i class="icon-warning-sign"></i>
        <div>
          <span>{l s='Active Threats' d='Modules.Psshieldguard.Admin'}</span>
          <strong>{$stats.active_threats|intval}</strong>
        </div>
      </div>
    </div>
    <div class="col-lg-2 col-md-4 col-sm-6">
      <div class="pssg-card card-purple">
        <i class="icon-lock"></i>
        <div>
          <span>{l s='Blocked IPs' d='Modules.Psshieldguard.Admin'}</span>
          <strong>{$stats.blocked_ips|intval}</strong>
        </div>
      </div>
    </div>
    <div class="col-lg-2 col-md-4 col-sm-6">
      <div class="pssg-card card-teal">
        <i class="icon-android"></i>
        <div>
          <span>{l s='Bot Detections (24h)' d='Modules.Psshieldguard.Admin'}</span>
          <strong>{$stats.bot_detections|intval}</strong>
        </div>
      </div>
    </div>
  </div>

  <div class="row pssg-panels">
    <div class="col-lg-8">
      <div class="panel pssg-panel">
        <h3><i class="icon-bar-chart"></i> {l s='Traffic Analytics (Last 60 Minutes)' d='Modules.Psshieldguard.Admin'}</h3>
        <canvas
          id="pssgTrafficChart"
          height="120"
          data-chart-labels="{$chart_labels_json|escape:'htmlall':'UTF-8'}"
          data-chart-requests="{$chart_requests_json|escape:'htmlall':'UTF-8'}"
          data-chart-blocked="{$chart_blocked_json|escape:'htmlall':'UTF-8'}"
          data-chart-bots="{$chart_bots_json|escape:'htmlall':'UTF-8'}"
        ></canvas>
      </div>
    </div>
    <div class="col-lg-4">
      <div class="panel pssg-panel">
        <h3><i class="icon-fire"></i> {l s='Top Attacking IPs' d='Modules.Psshieldguard.Admin'}</h3>
        <ul class="pssg-list">
          {if $top_ips|@count}
            {foreach from=$top_ips item=item}
              <li><code>{$item.ip_address|escape:'htmlall':'UTF-8'}</code> <span class="badge">{$item.hits|intval}</span></li>
            {/foreach}
          {else}
            <li>{l s='No data yet.' d='Modules.Psshieldguard.Admin'}</li>
          {/if}
        </ul>
      </div>
    </div>
  </div>

  <div class="row pssg-panels">
    <div class="col-lg-6">
      <div class="panel pssg-panel">
        <h3><i class="icon-flag"></i> {l s='Top Countries' d='Modules.Psshieldguard.Admin'}</h3>
        <ul class="pssg-list">
          {if $top_countries|@count}
            {foreach from=$top_countries item=item}
              <li><strong>{$item.country_iso|default:'--'|escape:'htmlall':'UTF-8'}</strong> <span class="badge">{$item.hits|intval}</span></li>
            {/foreach}
          {else}
            <li>{l s='No data yet.' d='Modules.Psshieldguard.Admin'}</li>
          {/if}
        </ul>
      </div>
    </div>
    <div class="col-lg-6">
      <div class="panel pssg-panel">
        <h3><i class="icon-bolt"></i> {l s='Top Attack Patterns' d='Modules.Psshieldguard.Admin'}</h3>
        <ul class="pssg-list">
          {if $top_patterns|@count}
            {foreach from=$top_patterns item=item}
              <li><span>{$item.pattern_key|default:'unknown'|escape:'htmlall':'UTF-8'}</span> <span class="badge">{$item.hits|intval}</span></li>
            {/foreach}
          {else}
            <li>{l s='No data yet.' d='Modules.Psshieldguard.Admin'}</li>
          {/if}
        </ul>
      </div>
    </div>
  </div>

  <div class="panel pssg-panel pssg-geo-panel">
    <h3><i class="icon-globe"></i> {l s='Country Access Control' d='Modules.Psshieldguard.Admin'}</h3>
    <p class="text-muted pssg-geo-help">
      {l s='Create dedicated country rules here. The resolver is optimized with cache-first lookup and can use trusted headers or local MaxMind database.' d='Modules.Psshieldguard.Admin'}
    </p>

    <div class="pssg-geo-status {if $geo_status.ready}is-ready{else}is-not-ready{/if}">
      <div class="pssg-geo-status-head">
        <span class="pssg-dot"></span>
        {if $geo_status.ready}
          <strong>{l s='Geo detection status: READY' d='Modules.Psshieldguard.Admin'}</strong>
        {else}
          <strong>{l s='Geo detection status: ATTENTION REQUIRED' d='Modules.Psshieldguard.Admin'}</strong>
        {/if}
      </div>
      <ul class="pssg-geo-meta">
        <li>{l s='Lookup mode:' d='Modules.Psshieldguard.Admin'} <code>{$geo_status.lookup_mode|escape:'htmlall':'UTF-8'}</code></li>
        <li>{l s='GeoIP library:' d='Modules.Psshieldguard.Admin'} <code>{if $geo_status.library_ok}OK{else}MISSING{/if}</code></li>
        <li>{l s='DB file:' d='Modules.Psshieldguard.Admin'} <code>{if $geo_status.db_exists}FOUND{else}NOT FOUND{/if}</code></li>
        <li>{l s='DB path:' d='Modules.Psshieldguard.Admin'} <code>{if $geo_status.db_path}{$geo_status.db_path|escape:'htmlall':'UTF-8'}{else}-{/if}</code></li>
        <li>{l s='PrestaShop geolocation:' d='Modules.Psshieldguard.Admin'} <code>{if $geo_status.ps_geolocation_enabled}ENABLED{else}DISABLED{/if}</code></li>
        <li>{l s='Header trust:' d='Modules.Psshieldguard.Admin'} <code>{if $geo_status.header_trust_enabled}ON{else}OFF{/if}</code></li>
      </ul>
      {if $geo_status.messages|@count}
        <ul class="pssg-geo-messages">
          {foreach from=$geo_status.messages item=msg}
            <li>{$msg|escape:'htmlall':'UTF-8'}</li>
          {/foreach}
        </ul>
      {/if}
    </div>

    <form method="post" action="{$module_link|escape:'htmlall':'UTF-8'}" class="pssg-geo-form">
      <input type="hidden" name="pssg_token" value="{$csrf_token|escape:'htmlall':'UTF-8'}">
      <input type="hidden" name="submitPsshieldguardGeoRules" value="1">

      <div class="form-group">
        <label>{l s='Geo Security Mode' d='Modules.Psshieldguard.Admin'}</label>
        <select class="form-control" name="PSSHIELDGUARD_GEO_MODE">
          <option value="off" {if $geo_settings.mode == 'off'}selected{/if}>{l s='Off' d='Modules.Psshieldguard.Admin'}</option>
          <option value="allow" {if $geo_settings.mode == 'allow'}selected{/if}>{l s='Allowlist (block other countries)' d='Modules.Psshieldguard.Admin'}</option>
          <option value="block" {if $geo_settings.mode == 'block'}selected{/if}>{l s='Blocklist (block listed countries)' d='Modules.Psshieldguard.Admin'}</option>
          <option value="throttle" {if $geo_settings.mode == 'throttle'}selected{/if}>{l s='Throttle listed countries' d='Modules.Psshieldguard.Admin'}</option>
        </select>
      </div>

      <div class="form-group">
        <label>{l s='Country ISO List' d='Modules.Psshieldguard.Admin'}</label>
        <textarea class="form-control" name="PSSHIELDGUARD_GEO_COUNTRY_LIST" rows="2" placeholder="{l s='Example: US,GB,DE,FR' d='Modules.Psshieldguard.Admin'}">{$geo_settings.country_list|escape:'htmlall':'UTF-8'}</textarea>
      </div>

      <div class="pssg-geo-grid">
        <div class="form-group">
          <label>{l s='Country Lookup Engine' d='Modules.Psshieldguard.Admin'}</label>
          <select class="form-control" name="PSSHIELDGUARD_GEO_LOOKUP_MODE">
            <option value="auto" {if $geo_settings.lookup_mode == 'auto'}selected{/if}>{l s='Auto (headers then MaxMind)' d='Modules.Psshieldguard.Admin'}</option>
            <option value="header" {if $geo_settings.lookup_mode == 'header'}selected{/if}>{l s='Trusted headers only (fastest)' d='Modules.Psshieldguard.Admin'}</option>
            <option value="maxmind" {if $geo_settings.lookup_mode == 'maxmind'}selected{/if}>{l s='MaxMind local database only' d='Modules.Psshieldguard.Admin'}</option>
          </select>
        </div>

        <div class="form-group">
          <label>{l s='Trust proxy country headers' d='Modules.Psshieldguard.Admin'}</label>
          <select class="form-control" name="PSSHIELDGUARD_GEO_TRUST_HEADERS">
            <option value="1" {if $geo_settings.trust_headers|intval === 1}selected{/if}>{l s='Yes' d='Admin.Global'}</option>
            <option value="0" {if $geo_settings.trust_headers|intval !== 1}selected{/if}>{l s='No' d='Admin.Global'}</option>
          </select>
        </div>
      </div>

      <div class="form-group">
        <label>{l s='MaxMind DB Path (optional)' d='Modules.Psshieldguard.Admin'}</label>
        <input type="text" class="form-control" name="PSSHIELDGUARD_GEOIP_DB_PATH" value="{$geo_settings.geoip_db_path|escape:'htmlall':'UTF-8'}" placeholder="/path/to/GeoLite2-Country.mmdb">
      </div>

      <button type="submit" class="btn btn-primary"><i class="icon-save"></i> {l s='Save Country Rules' d='Modules.Psshieldguard.Admin'}</button>
    </form>

    <div class="pssg-geo-test">
      <h4><i class="icon-search"></i> {l s='Test IP Lookup' d='Modules.Psshieldguard.Admin'}</h4>
      <form method="post" action="{$module_link|escape:'htmlall':'UTF-8'}" class="pssg-geo-test-form">
        <input type="hidden" name="pssg_token" value="{$csrf_token|escape:'htmlall':'UTF-8'}">
        <input type="hidden" name="submitPsshieldguardGeoTest" value="1">
        <input type="text" class="form-control" name="pssg_test_ip" value="{if isset($geo_test_result.ip)}{$geo_test_result.ip|escape:'htmlall':'UTF-8'}{/if}" placeholder="{l s='Enter IPv4 or IPv6 (e.g. 8.8.8.8)' d='Modules.Psshieldguard.Admin'}" required>
        <button type="submit" class="btn btn-default"><i class="icon-play"></i> {l s='Run Test' d='Modules.Psshieldguard.Admin'}</button>
      </form>

      {if isset($geo_test_result) && $geo_test_result}
        <div class="pssg-geo-test-result {if $geo_test_result.success}is-success{else}is-fail{/if}">
          <div><strong>{l s='IP:' d='Modules.Psshieldguard.Admin'}</strong> <code>{$geo_test_result.ip|escape:'htmlall':'UTF-8'}</code></div>
          <div><strong>{l s='Country:' d='Modules.Psshieldguard.Admin'}</strong> {if $geo_test_result.country}{$geo_test_result.country|escape:'htmlall':'UTF-8'}{else}-{/if}</div>
          <div><strong>{l s='Source:' d='Modules.Psshieldguard.Admin'}</strong> {$geo_test_result.source_label|escape:'htmlall':'UTF-8'} {if $geo_test_result.from_cache}<span class="label label-default">{l s='cached' d='Modules.Psshieldguard.Admin'}</span>{/if}</div>
          <div class="pssg-geo-test-message">{$geo_test_result.message|escape:'htmlall':'UTF-8'}</div>
          {if $geo_test_result.note}
            <div class="pssg-geo-test-note">{$geo_test_result.note|escape:'htmlall':'UTF-8'}</div>
          {/if}
        </div>
      {/if}
    </div>

    {if $geo_country_tags|@count}
      <div class="pssg-country-tags">
        <strong>{l s='Active country list:' d='Modules.Psshieldguard.Admin'}</strong>
        {foreach from=$geo_country_tags item=country}
          <span class="label label-default">{$country|escape:'htmlall':'UTF-8'}</span>
        {/foreach}
      </div>
    {/if}
  </div>

  <div class="panel pssg-panel pssg-settings">
    <!-- PSSG_SETTINGS_FORM -->
  </div>

  <div class="panel pssg-panel">
    <h3><i class="icon-globe"></i> {l s='Advanced IP Management' d='Modules.Psshieldguard.Admin'}</h3>

    <form method="post" action="{$module_link|escape:'htmlall':'UTF-8'}" class="form-inline pssg-filters">
      <input type="hidden" name="pssg_token" value="{$csrf_token|escape:'htmlall':'UTF-8'}">
      <input type="hidden" name="submitPsshieldguardFilter" value="1">
      <input type="text" class="form-control" name="pssg_search" value="{$filters.search|escape:'htmlall':'UTF-8'}" placeholder="{l s='Search IP or country' d='Modules.Psshieldguard.Admin'}">
      <select class="form-control" name="pssg_limit">
        <option value="25" {if $filters.limit == 25}selected{/if}>25</option>
        <option value="50" {if $filters.limit == 50}selected{/if}>50</option>
        <option value="100" {if $filters.limit == 100}selected{/if}>100</option>
      </select>
      <button type="submit" class="btn btn-primary pssg-filter-btn"><i class="icon-search"></i> {l s='Filter' d='Modules.Psshieldguard.Admin'}</button>
    </form>

    <form method="post" action="{$module_link|escape:'htmlall':'UTF-8'}" class="pssg-quick-action">
      <input type="hidden" name="pssg_token" value="{$csrf_token|escape:'htmlall':'UTF-8'}">
      <input type="hidden" name="submitPsshieldguardIpAction" value="1">
      <input type="text" class="form-control" name="ip_address" placeholder="{l s='Quick action IP (e.g. 203.0.113.10)' d='Modules.Psshieldguard.Admin'}" required>
      <select class="form-control" name="ip_action">
        <option value="block">{l s='Block' d='Modules.Psshieldguard.Admin'}</option>
        <option value="unblock">{l s='Unblock' d='Modules.Psshieldguard.Admin'}</option>
        <option value="whitelist">{l s='Whitelist' d='Modules.Psshieldguard.Admin'}</option>
        <option value="unwhitelist">{l s='Unwhitelist' d='Modules.Psshieldguard.Admin'}</option>
        <option value="remove">{l s='Remove' d='Modules.Psshieldguard.Admin'}</option>
      </select>
      <button type="submit" class="btn btn-default"><i class="icon-wrench"></i> {l s='Run Quick Action' d='Modules.Psshieldguard.Admin'}</button>
    </form>

    <form method="post" action="{$module_link|escape:'htmlall':'UTF-8'}">
      <input type="hidden" name="pssg_token" value="{$csrf_token|escape:'htmlall':'UTF-8'}">
      <input type="hidden" name="submitPsshieldguardBulkAction" value="1">

      <div class="pssg-bulk-actions">
        <select class="form-control" name="bulk_action">
          <option value="bulk_block">{l s='Bulk Block' d='Modules.Psshieldguard.Admin'}</option>
          <option value="bulk_unblock">{l s='Bulk Unblock' d='Modules.Psshieldguard.Admin'}</option>
          <option value="bulk_whitelist">{l s='Bulk Whitelist' d='Modules.Psshieldguard.Admin'}</option>
          <option value="bulk_remove">{l s='Bulk Remove' d='Modules.Psshieldguard.Admin'}</option>
        </select>
        <button type="submit" class="btn btn-primary"><i class="icon-check"></i> {l s='Apply' d='Modules.Psshieldguard.Admin'}</button>
      </div>

      <div class="table-responsive">
        <table class="table table-striped pssg-table">
          <thead>
            <tr>
              <th><input type="checkbox" id="pssg-select-all"></th>
              <th>{l s='IP' d='Modules.Psshieldguard.Admin'}</th>
              <th>{l s='Score' d='Modules.Psshieldguard.Admin'}</th>
              <th>{l s='Total Requests' d='Modules.Psshieldguard.Admin'}</th>
              <th>{l s='Blocked Requests' d='Modules.Psshieldguard.Admin'}</th>
              <th>{l s='Country' d='Modules.Psshieldguard.Admin'}</th>
              <th>{l s='Last Visit' d='Modules.Psshieldguard.Admin'}</th>
              <th>{l s='Status' d='Modules.Psshieldguard.Admin'}</th>
              <th>{l s='Actions' d='Modules.Psshieldguard.Admin'}</th>
            </tr>
          </thead>
          <tbody>
            {if $ip_rows|@count}
              {foreach from=$ip_rows item=row}
                <tr>
                  <td><input type="checkbox" name="selected_ips[]" value="{$row.ip_address|escape:'htmlall':'UTF-8'}"></td>
                  <td><code>{$row.ip_address|escape:'htmlall':'UTF-8'}</code></td>
                  <td><span class="badge">{$row.score|escape:'htmlall':'UTF-8'}</span></td>
                  <td>{$row.total_requests|intval}</td>
                  <td>{$row.blocked_requests|intval}</td>
                  <td>{$row.country_iso|default:'--'|escape:'htmlall':'UTF-8'}</td>
                  <td>{$row.last_request_at|default:'-'|escape:'htmlall':'UTF-8'}</td>
                  <td>
                    {if $row.is_whitelisted}
                      <span class="label label-success">{l s='Whitelisted' d='Modules.Psshieldguard.Admin'}</span>
                    {elseif $row.is_blocked}
                      <span class="label label-danger">{l s='Blocked' d='Modules.Psshieldguard.Admin'}</span>
                    {else}
                      <span class="label label-default">{l s='Monitor' d='Modules.Psshieldguard.Admin'}</span>
                    {/if}
                  </td>
                  <td>
                    <div class="pssg-actions-inline">
                      {if $row.is_blocked}
                        <a class="btn btn-xs btn-success" href="{$module_link|escape:'htmlall':'UTF-8'}&submitPsshieldguardIpAction=1&pssg_token={$csrf_token|escape:'url'}&ip_address={$row.ip_address|escape:'url'}&ip_action=unblock">{l s='Unblock' d='Modules.Psshieldguard.Admin'}</a>
                      {else}
                        <a class="btn btn-xs btn-danger" href="{$module_link|escape:'htmlall':'UTF-8'}&submitPsshieldguardIpAction=1&pssg_token={$csrf_token|escape:'url'}&ip_address={$row.ip_address|escape:'url'}&ip_action=block">{l s='Block' d='Modules.Psshieldguard.Admin'}</a>
                      {/if}

                      {if $row.is_whitelisted}
                        <a class="btn btn-xs btn-warning" href="{$module_link|escape:'htmlall':'UTF-8'}&submitPsshieldguardIpAction=1&pssg_token={$csrf_token|escape:'url'}&ip_address={$row.ip_address|escape:'url'}&ip_action=unwhitelist">{l s='Unwhitelist' d='Modules.Psshieldguard.Admin'}</a>
                      {else}
                        <a class="btn btn-xs btn-info" href="{$module_link|escape:'htmlall':'UTF-8'}&submitPsshieldguardIpAction=1&pssg_token={$csrf_token|escape:'url'}&ip_address={$row.ip_address|escape:'url'}&ip_action=whitelist">{l s='Whitelist' d='Modules.Psshieldguard.Admin'}</a>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/foreach}
            {else}
              <tr>
                <td colspan="9">{l s='No IP records found.' d='Modules.Psshieldguard.Admin'}</td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </form>

    <div class="pssg-pagination">
      <span>{l s='Total records:' d='Modules.Psshieldguard.Admin'} {$pagination.total|intval}</span>
      <span>{l s='Page' d='Modules.Psshieldguard.Admin'} {$pagination.page|intval} / {$pagination.pages|intval}</span>
      {if $pagination.page > 1}
        <a class="btn btn-default btn-xs" href="{$module_link|escape:'htmlall':'UTF-8'}&pssg_page={$pagination.page-1|intval}&pssg_limit={$filters.limit|intval}&pssg_search={$filters.search|escape:'url'}">{l s='Prev' d='Modules.Psshieldguard.Admin'}</a>
      {/if}
      {if $pagination.page < $pagination.pages}
        <a class="btn btn-default btn-xs" href="{$module_link|escape:'htmlall':'UTF-8'}&pssg_page={$pagination.page+1|intval}&pssg_limit={$filters.limit|intval}&pssg_search={$filters.search|escape:'url'}">{l s='Next' d='Modules.Psshieldguard.Admin'}</a>
      {/if}
    </div>
  </div>

  <div class="panel pssg-panel">
    <h3><i class="icon-time"></i> {l s='Recent Security Events' d='Modules.Psshieldguard.Admin'}</h3>
    <div class="table-responsive">
      <table class="table table-condensed">
        <thead>
          <tr>
            <th>{l s='Date' d='Modules.Psshieldguard.Admin'}</th>
            <th>{l s='Event' d='Modules.Psshieldguard.Admin'}</th>
            <th>{l s='IP' d='Modules.Psshieldguard.Admin'}</th>
            <th>{l s='Action' d='Modules.Psshieldguard.Admin'}</th>
            <th>{l s='URI' d='Modules.Psshieldguard.Admin'}</th>
          </tr>
        </thead>
        <tbody>
          {if $recent_events|@count}
            {foreach from=$recent_events item=event}
              <tr>
                <td>{$event.created_at|escape:'htmlall':'UTF-8'}</td>
                <td>{$event.event_type|escape:'htmlall':'UTF-8'}</td>
                <td><code>{$event.ip_address|escape:'htmlall':'UTF-8'}</code></td>
                <td>{$event.action_taken|escape:'htmlall':'UTF-8'}</td>
                <td>{$event.request_uri|default:'-'|escape:'htmlall':'UTF-8'}</td>
              </tr>
            {/foreach}
          {else}
            <tr>
              <td colspan="5">{l s='No recent security events.' d='Modules.Psshieldguard.Admin'}</td>
            </tr>
          {/if}
        </tbody>
      </table>
    </div>
  </div>
</div>
