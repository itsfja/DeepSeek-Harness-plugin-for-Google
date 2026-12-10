# Google Workspace for DeepSeek Harness

Twelve tools that let the agent read and write the user's own Gmail, Google Sheets,
Google Calendar and Google Drive. Authorization is an ordinary OAuth 2.0 desktop
grant: the user creates a client in their own Google Cloud project, the plugin runs
the consent flow against a loopback listener, and the refresh token is kept in the
Harness credential store rather than in configuration.

## Tools

| Tool | Effect |
| --- | --- |
| `google_status` | Reports whether a client and grant exist, and verifies the grant by refreshing it. |
| `google_connect` | Starts the consent flow and returns a URL. The token is stored automatically on redirect. |
| `gmail_search` | Searches the mailbox with Gmail query syntax; returns ids for `gmail_read`. |
| `gmail_read` | Reads one message: headers plus plain-text body. |
| `gmail_send` | Sends plain text. Registered only when `allowWrite` is true. |
| `sheets_info` | Lists a spreadsheet's tabs and their dimensions. |
| `sheets_read` | Reads a range as tab-separated rows. |
| `sheets_append` | Appends rows below existing data. Registered only when `allowWrite` is true. |
| `calendar_list` | Lists events in a window, recurring events expanded. |
| `calendar_create` | Creates an event. Registered only when `allowWrite` is true. |
| `drive_search` | Finds files by name, MIME type or raw Drive query. |
| `drive_read` | Reads a Google Doc as text, a Google Sheet as CSV, or a text file as-is. |

## Setup

1. In <https://console.cloud.google.com>, create or choose a project.
2. **APIs & Services → Library**: enable the Gmail API, Google Sheets API,
   Google Calendar API and Google Drive API.
3. **OAuth consent screen**: choose *External*, add your own Google address as a
   test user, then **publish** the app.
4. **Credentials → Create credentials → OAuth client ID → Desktop app**. Copy the
   client id and secret.
5. Ask the agent to connect, passing both values once:

   ```
   google_connect(clientId: "…apps.googleusercontent.com", clientSecret: "…")
   ```

   Open the returned URL, approve access, and the grant is stored. Later calls need
   no arguments.

Publishing the consent screen matters. While the app is in *Testing*, Google expires
refresh tokens after seven days, so the plugin would need re-authorizing every week.
An unverified app in production shows a one-time "Google hasn't verified this app"
warning, which is expected for a personal client.

## Configuration

The bundle's own `cordis.patch.yml` inserts the row with these defaults. To change
them for this profile without editing the package, add an id-targeted override to
`$DSH_PROFILE_DIR/cordis.patch.yml` — the profile layer is applied after the bundle
layer, and a targeted override replaces that row's whole config:

```yaml
- id: google-workspace
  name: '@local/dsh-plugin-google-workspace'
  config:
    gmail: true
    sheets: true
    calendar: true
    drive: true
    allowWrite: true
```

| Key | Default | Meaning |
| --- | --- | --- |
| `gmail` | `true` | Register the Gmail read tools. |
| `sheets` | `true` | Register the Sheets tools. |
| `calendar` | `true` | Register the Calendar tools. |
| `drive` | `true` | Register the Drive tools. |
| `allowWrite` | `false` | Also register `gmail_send`, `sheets_append` and `calendar_create`, and request write scopes. |
| `clientId` | `""` | OAuth client id, used only when no client record exists. |
| `clientSecret` | `""` | OAuth client secret, same precedence. Prefer the credential record. |
| `timeoutMs` | `30000` | Cooperative network budget for one tool call. |

The client id and secret resolve in this order: a `google-workspace/client`
credential record written by `google_connect`, then the config fields, then
`GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in the environment. The refresh token
lives only in the credential store, under `google-workspace/oauth`.

## Limitations

- Changing `allowWrite` or the tool groups replaces the requested scopes. Google
  only grants new scopes through a fresh consent, so call `google_connect` with
  `force: true` after changing them.
- One Google account per profile: the plugin stores a single grant.
- Write tools execute immediately. This profile runs with approvals disabled, so
  enabling `allowWrite` removes the confirmation step entirely.
- Results are text and bounded to 20,000 characters; large sheets and long mail
  bodies are truncated with an explicit marker.
- `drive_read` refuses binary files rather than returning bytes.
- The consent listener binds to `127.0.0.1` on a random port and closes after the
  redirect or after fifteen minutes.
