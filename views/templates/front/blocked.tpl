{*
* PS Shield Guard blocked page template.
*
* @author    Prestashopai
* @copyright 2026 Prestashopai
* @license   https://opensource.org/licenses/AFL-3.0 Academic Free License (AFL 3.0)
*}

<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Access Restricted</title>
  <style>
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: #f5f7fa;
      color: #2f3e4f;
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
    }
    .wrap {
      width: min(620px, 92vw);
      background: #fff;
      border: 1px solid #d8dee5;
      border-radius: 10px;
      padding: 24px;
      box-shadow: 0 2px 12px rgba(0,0,0,0.06);
    }
    h1 {
      margin: 0 0 10px;
      font-size: 26px;
    }
    p {
      margin: 0 0 8px;
      color: #4f5d6b;
    }
    .meta {
      margin-top: 16px;
      font-size: 13px;
      color: #6f7c87;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>{$status_code|intval} - {$message|escape:'htmlall':'UTF-8'}</h1>
    <p>{$reason|escape:'htmlall':'UTF-8'}</p>
    {if $retry_after|intval > 0}
      <p>{l s='Please retry after:' d='Modules.Psshieldguard.Front'} {$retry_after|intval} {l s='seconds' d='Modules.Psshieldguard.Front'}</p>
    {/if}
    <p class="meta">{l s='Protected by PS Shield Guard firewall.' d='Modules.Psshieldguard.Front'}</p>
  </div>
</body>
</html>
