# scs-saver

Cloudflare Worker for **Smart Contact Suite**. It reads the client list from the master **Employees** tab and appends each saved lead to the selected client's Google Sheet.

## What it does

- `GET /` -> `{"ok":true,"status":"ready"}` (also used for pre-warming)
- `GET /?clients=1&key=...&refresh=1` -> client list for the extension dropdown
- `POST /?key=...&client=<key>` -> appends a row to that client's spreadsheet

## Required secrets

Set these in Cloudflare (Workers & Pages -> scs-saver -> Settings -> Variables and Secrets):

| Name | Type | Notes |
| --- | --- | --- |
| `API_KEY` | Secret | Long random letters/numbers; used in the extension URL as `?key=...` |
| `MASTER_SHEET_ID` | Secret | `11cdwSqtgrE1OZNoKpXtTAC6oXqp0BddO8VirYOV3ol0` |
| `CLIENT_EMAIL` | Secret | Service account email |
| `PRIVATE_KEY` | Secret | Service account private key (full PEM) |
| `MASTER_TAB_NAME` | Text | `Employees` |
| `DEFAULT_SHEET_NAME` | Text | `Leads` |

Never commit the service-account JSON file.

## Deploy with Wrangler

```powershell
npm install
npx wrangler deploy
```

If Wrangler is not logged in, set `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`, or run `npx wrangler login`.

## Master sheet layout

The `Employees` tab needs at least:

- `Employer Name` (what the dropdown shows)
- `Employee Sheet URL` (the client's spreadsheet link)

Optional columns are picked up automatically when present:

- `Sheet Name` / `Tab Name` (defaults to `Leads`)
- `Client Doc URL` (use `|` between multiple document URLs)
- `Email`
- `Entries Completed`
- `Status`

Adding a client is just a new row. The Worker caches the list for 5 minutes; use `?refresh=1` when listing clients to force a refresh.

## Extension URL

```
https://scs-saver.<your-subdomain>.workers.dev/?key=YOUR_KEY&client=<client-key>
```

Example: `?key=...&client=ari`
