/**
 * Google Workspace tools for DeepSeek Harness.
 *
 * Authorization is an OAuth 2.0 installed-application flow with PKCE. The client
 * id and secret come from a credentials record written by `google_connect`, from
 * the plugin config, or from `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET`; the
 * resulting grant (a refresh token) is stored as a credentials record, never in
 * configuration. `google_connect` starts a one-shot loopback listener and returns
 * the consent URL immediately, so consent happens in the user's browser while the
 * session stays responsive.
 *
 * The plugin imports only Node built-ins. A locally linked bundle cannot resolve
 * the Host's own packages, so tool definitions are built from raw JSON Schema —
 * the shape the registry actually consumes — instead of importing `defineTool`,
 * and configuration defaults are applied here instead of through `Config`.
 *
 * Every tool returns one bounded text block; structured per-API payloads stay in
 * the Host instead of being re-sent to the model on every turn.
 *
 * @module @local/dsh-plugin-google-workspace
 */

import { createHash, randomBytes } from 'node:crypto'
import { createServer } from 'node:http'

/** Cordis plugin name used by loader diagnostics and the credential scope. */
export const name = 'google-workspace'

/** Services this plugin needs before it can activate. */
export const inject = ['tools', 'credentials']

const AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth'
const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token'
const GMAIL = 'https://gmail.googleapis.com/gmail/v1/users/me'
const SHEETS = 'https://sheets.googleapis.com/v4/spreadsheets'
const CALENDAR = 'https://www.googleapis.com/calendar/v3'
const DRIVE = 'https://www.googleapis.com/drive/v3'

/** Credential records owned by this plugin: `<scope>/<id>`. */
const GRANT_RECORD = 'google-workspace/oauth'
const CLIENT_RECORD = 'google-workspace/client'

/** Upper bound on any single tool result, in characters. */
const MAX_OUTPUT = 20_000

/** How long a consent listener stays open before it gives up, in milliseconds. */
const CONSENT_WINDOW_MS = 15 * 60 * 1000

/** Scopes per tool group: the read grant, and the write grant that replaces it. */
const READ_SCOPES = {
  gmail: 'https://www.googleapis.com/auth/gmail.readonly',
  sheets: 'https://www.googleapis.com/auth/spreadsheets.readonly',
  calendar: 'https://www.googleapis.com/auth/calendar.readonly',
  drive: 'https://www.googleapis.com/auth/drive.readonly',
}

const WRITE_SCOPES = {
  gmail: 'https://www.googleapis.com/auth/gmail.send',
  sheets: 'https://www.googleapis.com/auth/spreadsheets',
  calendar: 'https://www.googleapis.com/auth/calendar',
  drive: 'https://www.googleapis.com/auth/drive.readonly',
}

const SETUP_HELP = [
  'No Google OAuth client is configured. Create one once:',
  '1. Open https://console.cloud.google.com and create (or pick) a project.',
  '2. APIs & Services > Library: enable Gmail API, Google Sheets API, Google Calendar API and Google Drive API.',
  '3. OAuth consent screen: choose External, add your own Google address as a test user, then publish the app.',
  '4. Credentials > Create credentials > OAuth client ID > Application type "Desktop app".',
  '5. Call google_connect with the resulting clientId and clientSecret.',
  'Publish the consent screen before connecting: while the app is in Testing, Google expires refresh tokens after seven days.',
].join('\n')

/** Build a registry-ready tool definition from raw JSON Schema parameters. */
function tool(name, description, parameters, execute, options = {}) {
  return {
    name,
    description,
    parameters,
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: String(value) }],
    },
    ...options.isConcurrencySafe === true ? { isConcurrencySafe: () => true } : {},
    execute,
  }
}

/** Parameters for a tool that takes no arguments. */
function noParameters() {
  return { type: 'object', additionalProperties: false, properties: {} }
}

/** Throw a clear error when a required string argument is absent or blank. */
function requiredText(args, key) {
  const value = args?.[key]
  if (typeof value !== 'string' || value.trim().length === 0) throw new Error(`${key} is required`)
  return value
}

/** Encode a buffer as unpadded base64url, as the OAuth and Gmail APIs expect. */
function base64url(input) {
  return input.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** Decode a base64url string to UTF-8 text. */
function decodeBase64url(value) {
  return Buffer.from(String(value).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')
}

/** Shorten one textual result and say how much was dropped. */
function clamp(text, limit = MAX_OUTPUT) {
  const value = String(text ?? '')
  if (value.length <= limit) return value
  return `${value.slice(0, limit)}\n\n[truncated: ${value.length - limit} more characters. Narrow the request to see the rest.]`
}

/** Collapse a cell into one TSV-safe field. */
function cell(value) {
  if (value === null || value === undefined) return ''
  return String(value).replace(/[\t\r\n]+/g, ' ')
}

/** Reduce HTML to readable text for messages that carry no plain part. */
function stripHtml(html) {
  return String(html)
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|li|h[1-6])>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
}

/** Turn a Gmail media-type part tree into readable text. */
function messageText(payload) {
  const parts = []
  const walk = (part) => {
    if (part === undefined || part === null) return
    if (part.body?.data !== undefined) {
      parts.push({ mime: String(part.mimeType ?? ''), text: decodeBase64url(part.body.data) })
    }
    for (const child of part.parts ?? []) walk(child)
  }
  walk(payload)
  const plain = parts.filter(part => part.mime === 'text/plain').map(part => part.text).join('\n')
  if (plain.trim().length > 0) return plain.trim()
  const html = parts.filter(part => part.mime === 'text/html').map(part => part.text).join('\n')
  if (html.trim().length > 0) return stripHtml(html)
  return parts.map(part => part.text).join('\n').trim()
}

/** Read one message header by case-insensitive name. */
function header(headers, wanted) {
  const hit = (headers ?? []).find(item => String(item.name ?? '').toLowerCase() === wanted.toLowerCase())
  return hit === undefined ? '' : String(hit.value ?? '')
}

/** Escape a value for a Drive `q` string literal. */
function driveLiteral(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'")
}

/** RFC 2047 encode a header value only when it is not plain ASCII. */
function encodeHeader(value) {
  const text = String(value).replace(/[\r\n]+/g, ' ')
  if (/^[\x20-\x7E]*$/.test(text)) return text
  return `=?UTF-8?B?${Buffer.from(text, 'utf8').toString('base64')}?=`
}

/**
 * Register the Google Workspace tools.
 * @param ctx - registrant context carrying the tool registry and credential store.
 * @param config - which tool groups to expose and whether write tools are allowed.
 */
export function apply(ctx, config) {
  const settings = config ?? {}
  const resolved = {
    gmail: settings.gmail ?? true,
    sheets: settings.sheets ?? true,
    calendar: settings.calendar ?? true,
    drive: settings.drive ?? true,
    allowWrite: settings.allowWrite ?? false,
    clientId: settings.clientId ?? '',
    clientSecret: settings.clientSecret ?? '',
    timeoutMs: Number.isFinite(settings.timeoutMs) && settings.timeoutMs > 0 ? settings.timeoutMs : 30_000,
  }

  /** In-memory access-token cache; the refresh token is the durable credential. */
  let cached = { token: '', expiresAt: 0 }
  /** The one open consent listener, if any. */
  let pending = null

  /** The scopes this deployment asks for. */
  function scopes() {
    const table = resolved.allowWrite ? WRITE_SCOPES : READ_SCOPES
    const wanted = new Set(['openid', 'email'])
    for (const group of ['gmail', 'sheets', 'calendar', 'drive']) {
      if (resolved[group]) wanted.add(table[group])
    }
    return [...wanted]
  }

  /** Read one plugin-owned credential record payload. */
  async function readRecord(key) {
    const record = await ctx.credentials.readRecord(key)
    return record?.payload
  }

  /** Replace one plugin-owned credential record payload. */
  async function writeRecord(key, payload) {
    await ctx.credentials.modifyRecord(key, async () => ({ kind: 'grant', payload }))
  }

  /** Resolve the OAuth client, preferring a stored record over config and env. */
  async function resolveClient(override) {
    if (override?.clientId !== undefined && override?.clientSecret !== undefined) {
      return { id: override.clientId, secret: override.clientSecret, source: 'this call' }
    }
    const stored = await readRecord(CLIENT_RECORD)
    if (stored?.clientId && stored?.clientSecret) {
      return { id: stored.clientId, secret: stored.clientSecret, source: 'credential store' }
    }
    if (resolved.clientId && resolved.clientSecret) {
      return { id: resolved.clientId, secret: resolved.clientSecret, source: 'plugin config' }
    }
    if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
      return { id: process.env.GOOGLE_CLIENT_ID, secret: process.env.GOOGLE_CLIENT_SECRET, source: 'environment' }
    }
    return { id: '', secret: '', source: 'missing' }
  }

  /** Request cancellation plus the cooperative network budget. */
  function signalFor(exec) {
    const budget = AbortSignal.timeout(resolved.timeoutMs)
    return exec?.signal === undefined ? budget : AbortSignal.any([exec.signal, budget])
  }

  /** Exchange an authorization code for tokens. */
  async function exchangeCode(code, redirectUri, verifier, client) {
    const body = new URLSearchParams({
      client_id: client.id,
      client_secret: client.secret,
      code,
      code_verifier: verifier,
      grant_type: 'authorization_code',
      redirect_uri: redirectUri,
    })
    const response = await fetch(TOKEN_ENDPOINT, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body,
    })
    const json = await response.json().catch(() => ({}))
    if (!response.ok) {
      throw new Error(`token exchange failed (${response.status}): ${json.error_description ?? json.error ?? 'unknown error'}`)
    }
    return json
  }

  /** Return a usable access token, refreshing it when the cache is stale. */
  async function accessToken() {
    const now = Date.now()
    if (cached.token && cached.expiresAt > now + 60_000) return cached.token
    const grant = await readRecord(GRANT_RECORD)
    if (!grant?.refreshToken) {
      throw new Error('Google Workspace is not connected. Call google_connect to authorize an account first.')
    }
    const client = await resolveClient()
    if (!client.id || !client.secret) throw new Error(SETUP_HELP)
    const body = new URLSearchParams({
      client_id: client.id,
      client_secret: client.secret,
      refresh_token: grant.refreshToken,
      grant_type: 'refresh_token',
    })
    const response = await fetch(TOKEN_ENDPOINT, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body,
    })
    const json = await response.json().catch(() => ({}))
    if (!response.ok) {
      const reason = String(json.error ?? '')
      const suffix = reason === 'invalid_grant'
        ? ' The stored grant is no longer valid; call google_connect with force: true to authorize again.'
        : ''
      throw new Error(`Google token refresh failed (${response.status}): ${json.error_description ?? reason ?? 'unknown error'}.${suffix}`)
    }
    cached = {
      token: String(json.access_token ?? ''),
      expiresAt: Date.now() + (Number(json.expires_in ?? 3600) * 1000),
    }
    await writeRecord(GRANT_RECORD, {
      ...grant,
      accessToken: cached.token,
      expiresAt: cached.expiresAt,
      scopes: json.scope ?? grant.scopes,
    })
    return cached.token
  }

  /** Call a Google JSON API with the current access token. */
  async function api(url, options = {}) {
    const token = await accessToken()
    const hasBody = options.body !== undefined
    const response = await fetch(url, {
      method: options.method ?? 'GET',
      headers: {
        authorization: `Bearer ${token}`,
        ...hasBody ? { 'content-type': 'application/json' } : {},
        ...options.headers,
      },
      body: hasBody ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
    })
    const text = await response.text()
    let json = {}
    try {
      json = text.length > 0 ? JSON.parse(text) : {}
    } catch {
      json = { raw: text }
    }
    if (!response.ok) {
      const detail = json?.error?.message ?? (typeof json?.error === 'string' ? json.error : '')
      throw new Error(`Google API ${response.status}${detail ? `: ${detail}` : `: ${response.statusText}`}`)
    }
    return json
  }

  /** Call a Google endpoint that returns a document rather than JSON. */
  async function apiText(url, signal) {
    const token = await accessToken()
    const response = await fetch(url, { headers: { authorization: `Bearer ${token}` }, signal })
    const text = await response.text()
    if (!response.ok) {
      let detail = ''
      try {
        detail = JSON.parse(text)?.error?.message ?? ''
      } catch {
        detail = ''
      }
      throw new Error(`Google API ${response.status}${detail ? `: ${detail}` : `: ${response.statusText}`}`)
    }
    return text
  }

  /** Close any open consent listener. */
  function closePending() {
    if (pending === null) return
    clearTimeout(pending.timer)
    pending.server.close()
    pending = null
  }

  /** Answer the browser after the consent redirect. */
  function answer(response, status, message) {
    const body = '<!doctype html><html lang="en"><meta charset="utf-8"><title>Google Workspace</title>'
      + '<body style="font:16px/1.5 system-ui,sans-serif;margin:3rem auto;max-width:34rem;padding:0 1.5rem;color:#15181d">'
      + `<h1 style="font-size:1.25rem">${message}</h1>`
      + '<p style="color:#6b7280">You can close this tab and return to DeepSeek Harness.</p></body></html>'
    response.writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
    response.end(body)
  }

  // ---------------------------------------------------------------------------
  // Connection
  // ---------------------------------------------------------------------------

  ctx.tools.register(tool(
    'google_status',
    'Report whether a Google account is connected to this Harness, which scopes were granted, and which Google tool groups are enabled. Verifies the stored grant by refreshing it.',
    noParameters(),
    async () => {
      const client = await resolveClient()
      const grant = await readRecord(GRANT_RECORD)
      const lines = ['Google Workspace status']
      lines.push(`  OAuth client: ${client.id ? `configured (${client.source})` : 'missing'}`)
      lines.push(`  Connected: ${grant?.refreshToken ? 'yes (refresh token stored)' : 'no'}`)
      if (grant?.scopes) lines.push(`  Granted scopes: ${grant.scopes}`)
      const groups = ['gmail', 'sheets', 'calendar', 'drive'].filter(group => resolved[group])
      lines.push(`  Tool groups: ${groups.length > 0 ? groups.join(', ') : 'none'}`)
      lines.push(`  Write tools: ${resolved.allowWrite ? 'enabled' : 'disabled'}`)
      if (grant?.refreshToken) {
        try {
          await accessToken()
          lines.push('  Token refresh: ok')
        } catch (error) {
          lines.push(`  Token refresh: FAILED — ${error instanceof Error ? error.message : String(error)}`)
        }
      } else {
        lines.push('  Next step: call google_connect to start authorization.')
      }
      return lines.join('\n')
    },
    { isConcurrencySafe: true },
  ))

  ctx.tools.register(tool(
    'google_connect',
    'Authorize a Google account for this Harness. Starts a local callback listener and returns a consent URL; the user opens it in a browser, and the refresh token is stored automatically when Google redirects back. Safe to call again to check or re-authorize.',
    {
      type: 'object',
      additionalProperties: false,
      properties: {
        clientId: {
          type: 'string',
          description: 'OAuth client id from a Google Cloud "Desktop app" client. Provide it together with clientSecret to store a new client.',
        },
        clientSecret: {
          type: 'string',
          description: 'OAuth client secret for that client. Stored in the credential store when supplied.',
        },
        force: {
          type: 'boolean',
          description: 'Start a new consent flow even when a valid grant is already stored.',
        },
      },
    },
    async (args) => {
      const grant = await readRecord(GRANT_RECORD)
      if (grant?.refreshToken && args.force !== true) {
        try {
          await accessToken()
          return 'Google Workspace is already connected and the stored grant refreshes successfully. Pass force: true to authorize a different account or change scopes.'
        } catch {
          // A stale grant must be replaced, so fall through to a new consent flow.
        }
      }

      if (args.clientId !== undefined && args.clientSecret !== undefined) {
        await writeRecord(CLIENT_RECORD, { clientId: args.clientId, clientSecret: args.clientSecret })
      }
      const client = await resolveClient()
      if (!client.id || !client.secret) throw new Error(SETUP_HELP)

      closePending()
      const verifier = base64url(randomBytes(32))
      const challenge = base64url(createHash('sha256').update(verifier).digest())
      const state = base64url(randomBytes(16))
      const server = createServer()

      await new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(0, '127.0.0.1', () => resolve())
      })
      const { port } = server.address()
      const redirectUri = `http://127.0.0.1:${port}`
      const timer = setTimeout(() => closePending(), CONSENT_WINDOW_MS)
      timer.unref?.()
      pending = { server, timer }

      server.on('request', (request, response) => {
        const url = new URL(request.url ?? '/', redirectUri)
        if (url.pathname !== '/') {
          answer(response, 404, 'Not found')
          return
        }
        if (url.searchParams.get('error') !== null) {
          answer(response, 400, `Authorization was not granted: ${url.searchParams.get('error')}`)
          closePending()
          return
        }
        if (url.searchParams.get('state') !== state) {
          answer(response, 400, 'Authorization state did not match')
          return
        }
        const code = url.searchParams.get('code')
        if (code === null) {
          answer(response, 400, 'Authorization code was missing')
          return
        }
        void (async () => {
          try {
            const tokens = await exchangeCode(code, redirectUri, verifier, client)
            if (typeof tokens.refresh_token !== 'string' || tokens.refresh_token.length === 0) {
              throw new Error('Google returned no refresh token. Revoke the app at https://myaccount.google.com/permissions and connect again.')
            }
            cached = {
              token: String(tokens.access_token ?? ''),
              expiresAt: Date.now() + (Number(tokens.expires_in ?? 3600) * 1000),
            }
            await writeRecord(GRANT_RECORD, {
              refreshToken: tokens.refresh_token,
              accessToken: cached.token,
              expiresAt: cached.expiresAt,
              scopes: tokens.scope ?? scopes().join(' '),
              connectedAt: new Date().toISOString(),
            })
            answer(response, 200, 'Google Workspace connected.')
          } catch (error) {
            const message = error instanceof Error ? error.message : String(error)
            answer(response, 500, `Connection failed: ${message}`)
          } finally {
            closePending()
          }
        })()
      })

      const authUrl = new URL(AUTH_ENDPOINT)
      authUrl.search = new URLSearchParams({
        client_id: client.id,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: scopes().join(' '),
        access_type: 'offline',
        prompt: 'consent',
        include_granted_scopes: 'true',
        state,
        code_challenge: challenge,
        code_challenge_method: 'S256',
      }).toString()

      return [
        'Google authorization is ready. Open this URL in a browser and approve access:',
        '',
        authUrl.toString(),
        '',
        `Waiting for the callback on ${redirectUri}. The refresh token is stored automatically.`,
        `This link stays valid for ${Math.round(CONSENT_WINDOW_MS / 60000)} minutes; call google_status afterwards to confirm.`,
      ].join('\n')
    },
  ))

  // ---------------------------------------------------------------------------
  // Gmail
  // ---------------------------------------------------------------------------

  if (resolved.gmail) {
    ctx.tools.register(tool(
      'gmail_search',
      'Search the connected Gmail mailbox using Gmail query syntax. Returns one line per matching message with its id, sender, date and subject; pass an id to gmail_read for the body.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          query: {
            type: 'string',
            description: 'Gmail query, e.g. "from:bank newer_than:14d" or "subject:statement has:attachment". Same syntax as the Gmail search box.',
          },
          maxResults: {
            type: 'integer',
            description: 'Messages to return, 1-25. Defaults to 10.',
          },
          includeSpamTrash: {
            type: 'boolean',
            description: 'Include spam and trash. Defaults to false.',
          },
        },
        required: ['query'],
      },
      async (args, exec) => {
        const query = requiredText(args, 'query')
        const limit = Math.min(Math.max(Number(args.maxResults ?? 10), 1), 25)
        const signal = signalFor(exec)
        const search = new URLSearchParams({
          q: query,
          maxResults: String(limit),
          includeSpamTrash: String(args.includeSpamTrash === true),
        })
        const list = await api(`${GMAIL}/messages?${search}`, { signal })
        const messages = list.messages ?? []
        if (messages.length === 0) return 'No messages matched that query.'
        const fields = 'id,threadId,snippet,payload/headers'
        const fetched = await Promise.allSettled(messages.map(entry =>
          api(`${GMAIL}/messages/${entry.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date&fields=${fields}`, { signal })))
        const lines = []
        for (const result of fetched) {
          if (result.status !== 'fulfilled') continue
          const message = result.value
          const headers = message.payload?.headers
          const snippet = String(message.snippet ?? '').replace(/\s+/g, ' ').slice(0, 140)
          lines.push([
            `- ${header(headers, 'Date') || 'no date'}`,
            `from ${header(headers, 'From') || 'unknown'}`,
            `- ${header(headers, 'Subject') || '(no subject)'}`,
            `(id: ${message.id})`,
            snippet ? `\n    ${snippet}` : '',
          ].join(' '))
        }
        if (lines.length === 0) return 'Matched messages could not be read; they may have been deleted.'
        return clamp(`${lines.length} message(s):\n${lines.join('\n')}`)
      },
      { isConcurrencySafe: true },
    ))

    ctx.tools.register(tool(
      'gmail_read',
      'Read one Gmail message by id, including its headers and plain-text body. Long bodies are truncated.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          id: {
            type: 'string',
            description: 'Message id from gmail_search.',
          },
          maxChars: {
            type: 'integer',
            description: 'Body characters to return. Defaults to 15000.',
          },
        },
        required: ['id'],
      },
      async (args, exec) => {
        const id = requiredText(args, 'id')
        const signal = signalFor(exec)
        const message = await api(`${GMAIL}/messages/${encodeURIComponent(id)}?format=full`, { signal })
        const headers = message.payload?.headers
        const body = messageText(message.payload)
        const limit = Math.min(Math.max(Number(args.maxChars ?? 15_000), 500), MAX_OUTPUT)
        return clamp([
          `From: ${header(headers, 'From')}`,
          `To: ${header(headers, 'To')}`,
          header(headers, 'Cc') ? `Cc: ${header(headers, 'Cc')}` : '',
          `Date: ${header(headers, 'Date')}`,
          `Subject: ${header(headers, 'Subject')}`,
          `Message-Id: ${message.id}`,
          '',
          body.length > 0 ? body.slice(0, limit) : '(no readable body)',
          body.length > limit ? `\n[body truncated: ${body.length - limit} more characters]` : '',
        ].filter(line => line !== '').join('\n'))
      },
      { isConcurrencySafe: true },
    ))
  }

  if (resolved.gmail && resolved.allowWrite) {
    ctx.tools.register(tool(
      'gmail_send',
      'Send a plain-text email from the connected Gmail account. Sends immediately with no confirmation step.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          to: { type: 'string', description: 'Recipient address, or several separated by commas.' },
          subject: { type: 'string', description: 'Subject line.' },
          body: { type: 'string', description: 'Plain-text message body.' },
          cc: { type: 'string', description: 'Cc recipients, comma separated.' },
          bcc: { type: 'string', description: 'Bcc recipients, comma separated.' },
        },
        required: ['to', 'subject', 'body'],
      },
      async (args, exec) => {
        const to = requiredText(args, 'to')
        const subject = requiredText(args, 'subject')
        const body = requiredText(args, 'body')
        const signal = signalFor(exec)
        const mime = [
          `To: ${to.replace(/[\r\n]+/g, ' ')}`,
          args.cc ? `Cc: ${String(args.cc).replace(/[\r\n]+/g, ' ')}` : '',
          args.bcc ? `Bcc: ${String(args.bcc).replace(/[\r\n]+/g, ' ')}` : '',
          `Subject: ${encodeHeader(subject)}`,
          'MIME-Version: 1.0',
          'Content-Type: text/plain; charset="UTF-8"',
          'Content-Transfer-Encoding: base64',
          '',
          Buffer.from(body, 'utf8').toString('base64'),
        ].filter(line => line !== '').join('\r\n')
        const sent = await api(`${GMAIL}/messages/send`, {
          method: 'POST',
          body: { raw: base64url(Buffer.from(mime, 'utf8')) },
          signal,
        })
        return `Sent. Message id: ${sent.id ?? '(unknown)'}`
      },
    ))
  }

  // ---------------------------------------------------------------------------
  // Sheets
  // ---------------------------------------------------------------------------

  if (resolved.sheets) {
    ctx.tools.register(tool(
      'sheets_info',
      'List the tabs of a Google Spreadsheet with their row and column counts, plus the spreadsheet title. Use it to learn the tab names that sheets_read expects.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          spreadsheetId: {
            type: 'string',
            description: 'Spreadsheet id: the long token in the sheet URL between /d/ and /edit.',
          },
        },
        required: ['spreadsheetId'],
      },
      async (args, exec) => {
        const id = requiredText(args, 'spreadsheetId')
        const fields = 'properties.title,sheets.properties'
        const info = await api(`${SHEETS}/${encodeURIComponent(id)}?fields=${encodeURIComponent(fields)}`, { signal: signalFor(exec) })
        const tabs = (info.sheets ?? []).map((sheet) => {
          const properties = sheet.properties ?? {}
          const grid = properties.gridProperties ?? {}
          return `- ${properties.title} (${grid.rowCount ?? '?'} rows x ${grid.columnCount ?? '?'} columns)`
        })
        return clamp(`Spreadsheet: ${info.properties?.title ?? '(untitled)'}\n${tabs.join('\n') || '(no tabs)'}`)
      },
      { isConcurrencySafe: true },
    ))

    ctx.tools.register(tool(
      'sheets_read',
      'Read a range from a Google Sheet. Returns the values as tab-separated rows, with the row and column count above them.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          spreadsheetId: {
            type: 'string',
            description: 'Spreadsheet id from the sheet URL.',
          },
          range: {
            type: 'string',
            description: 'A1 notation, e.g. "Transactions!A1:F200", or a bare tab name such as "Transactions" to read all of it.',
          },
          unformatted: {
            type: 'boolean',
            description: 'Return raw stored values (numbers as numbers, dates as serials) instead of formatted display text. Defaults to false.',
          },
        },
        required: ['spreadsheetId', 'range'],
      },
      async (args, exec) => {
        const id = requiredText(args, 'spreadsheetId')
        const range = requiredText(args, 'range')
        const valueRenderOption = args.unformatted === true ? 'UNFORMATTED_VALUE' : 'FORMATTED_VALUE'
        const url = `${SHEETS}/${encodeURIComponent(id)}/values/${encodeURIComponent(range)}?majorDimension=ROWS&valueRenderOption=${valueRenderOption}`
        const data = await api(url, { signal: signalFor(exec) })
        const rows = data.values ?? []
        if (rows.length === 0) return `Range ${range} is empty.`
        const width = rows.reduce((widest, row) => Math.max(widest, row.length), 0)
        const body = rows.map(row => row.map(cell).join('\t')).join('\n')
        return clamp(`${rows.length} row(s) x ${width} column(s) from ${data.range ?? range}:\n${body}`)
      },
      { isConcurrencySafe: true },
    ))
  }

  if (resolved.sheets && resolved.allowWrite) {
    ctx.tools.register(tool(
      'sheets_append',
      'Append rows to a Google Sheet directly below its existing data. Writes immediately with no confirmation step.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          spreadsheetId: {
            type: 'string',
            description: 'Spreadsheet id from the sheet URL.',
          },
          range: {
            type: 'string',
            description: 'Tab or range that locates the table, e.g. "Transactions!A1:F1". Appending starts after the last row of that table.',
          },
          values: {
            type: 'array',
            description: 'Rows to append; each row is an array of cell values, in column order.',
            items: { type: 'array', items: { type: 'string' } },
          },
        },
        required: ['spreadsheetId', 'range', 'values'],
      },
      async (args, exec) => {
        const id = requiredText(args, 'spreadsheetId')
        const range = requiredText(args, 'range')
        const rows = (args.values ?? []).map(row => (Array.isArray(row) ? row.map(value => String(value)) : []))
        if (rows.length === 0) throw new Error('values must contain at least one row')
        const url = `${SHEETS}/${encodeURIComponent(id)}/values/${encodeURIComponent(range)}:append`
          + '?valueInputOption=USER_ENTERED&insertDataOption=INSERT_ROWS'
        const result = await api(url, { method: 'POST', body: { values: rows }, signal: signalFor(exec) })
        const updates = result.updates ?? {}
        return `Appended ${updates.updatedRows ?? rows.length} row(s) to ${updates.updatedRange ?? range}.`
      },
    ))
  }

  // ---------------------------------------------------------------------------
  // Calendar
  // ---------------------------------------------------------------------------

  if (resolved.calendar) {
    ctx.tools.register(tool(
      'calendar_list',
      'List Google Calendar events in a time window, ordered by start time. Recurring events are expanded into individual occurrences.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          timeMin: {
            type: 'string',
            description: 'Window start as an ISO 8601 timestamp. Defaults to now.',
          },
          timeMax: {
            type: 'string',
            description: 'Window end as an ISO 8601 timestamp. Defaults to 14 days after the start.',
          },
          maxResults: {
            type: 'integer',
            description: 'Events to return, 1-50. Defaults to 25.',
          },
          calendarId: {
            type: 'string',
            description: 'Calendar id. Defaults to "primary".',
          },
        },
      },
      async (args, exec) => {
        const start = args.timeMin ? new Date(args.timeMin) : new Date()
        if (Number.isNaN(start.getTime())) throw new Error('timeMin must be an ISO 8601 timestamp')
        const end = args.timeMax ? new Date(args.timeMax) : new Date(start.getTime() + (14 * 24 * 60 * 60 * 1000))
        if (Number.isNaN(end.getTime())) throw new Error('timeMax must be an ISO 8601 timestamp')
        const limit = Math.min(Math.max(Number(args.maxResults ?? 25), 1), 50)
        const query = new URLSearchParams({
          timeMin: start.toISOString(),
          timeMax: end.toISOString(),
          singleEvents: 'true',
          orderBy: 'startTime',
          maxResults: String(limit),
        })
        const calendarId = encodeURIComponent(args.calendarId ?? 'primary')
        const data = await api(`${CALENDAR}/calendars/${calendarId}/events?${query}`, { signal: signalFor(exec) })
        const events = data.items ?? []
        if (events.length === 0) return `No events between ${start.toISOString()} and ${end.toISOString()}.`
        const lines = events.map((event) => {
          const when = event.start?.dateTime ?? event.start?.date ?? 'unknown time'
          const place = event.location ? ` @ ${event.location}` : ''
          return `- ${when} - ${event.summary ?? '(no title)'}${place} (id: ${event.id})`
        })
        return clamp(`${lines.length} event(s):\n${lines.join('\n')}`)
      },
      { isConcurrencySafe: true },
    ))
  }

  if (resolved.calendar && resolved.allowWrite) {
    ctx.tools.register(tool(
      'calendar_create',
      'Create a Google Calendar event. Writes immediately with no confirmation step.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          summary: { type: 'string', description: 'Event title.' },
          start: { type: 'string', description: 'Start as an ISO 8601 timestamp with an offset, e.g. 2026-12-14T09:00:00+00:00.' },
          end: { type: 'string', description: 'End as an ISO 8601 timestamp with an offset.' },
          description: { type: 'string', description: 'Event notes.' },
          location: { type: 'string', description: 'Event location.' },
          calendarId: { type: 'string', description: 'Calendar id. Defaults to "primary".' },
        },
        required: ['summary', 'start', 'end'],
      },
      async (args, exec) => {
        const summary = requiredText(args, 'summary')
        const start = requiredText(args, 'start')
        const end = requiredText(args, 'end')
        const payload = {
          summary,
          start: { dateTime: start },
          end: { dateTime: end },
          ...args.description ? { description: args.description } : {},
          ...args.location ? { location: args.location } : {},
        }
        const calendarId = encodeURIComponent(args.calendarId ?? 'primary')
        const event = await api(`${CALENDAR}/calendars/${calendarId}/events`, {
          method: 'POST',
          body: payload,
          signal: signalFor(exec),
        })
        return `Created "${event.summary ?? summary}" starting ${event.start?.dateTime ?? start}.\n${event.htmlLink ?? ''}`.trim()
      },
    ))
  }

  // ---------------------------------------------------------------------------
  // Drive
  // ---------------------------------------------------------------------------

  if (resolved.drive) {
    ctx.tools.register(tool(
      'drive_search',
      'Search Google Drive by file name, MIME type or a raw Drive query. Returns file ids usable with drive_read.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          name: { type: 'string', description: 'Substring of the file name to match.' },
          mimeType: { type: 'string', description: 'Exact MIME type, e.g. application/vnd.google-apps.spreadsheet.' },
          query: { type: 'string', description: 'Additional raw Drive query fragment, ANDed with the other filters.' },
          maxResults: { type: 'integer', description: 'Files to return, 1-50. Defaults to 20.' },
        },
      },
      async (args, exec) => {
        const clauses = ['trashed = false']
        if (args.name) clauses.push(`name contains '${driveLiteral(args.name)}'`)
        if (args.mimeType) clauses.push(`mimeType = '${driveLiteral(args.mimeType)}'`)
        if (args.query) clauses.push(`(${args.query})`)
        const limit = Math.min(Math.max(Number(args.maxResults ?? 20), 1), 50)
        const fields = 'files(id,name,mimeType,modifiedTime,webViewLink,size)'
        const query = new URLSearchParams({
          q: clauses.join(' and '),
          pageSize: String(limit),
          orderBy: 'modifiedTime desc',
          fields,
        })
        const data = await api(`${DRIVE}/files?${query}`, { signal: signalFor(exec) })
        const files = data.files ?? []
        if (files.length === 0) return 'No files matched.'
        const lines = files.map(file => `- ${file.name} - ${file.mimeType} - modified ${file.modifiedTime ?? '?'} (id: ${file.id})`)
        return clamp(`${lines.length} file(s):\n${lines.join('\n')}`)
      },
      { isConcurrencySafe: true },
    ))

    ctx.tools.register(tool(
      'drive_read',
      'Read a Google Drive file as text: a Google Doc as plain text, a Google Sheet as CSV, or a plain-text file as-is. Other binary formats are refused.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          fileId: { type: 'string', description: 'File id from drive_search.' },
          maxChars: { type: 'integer', description: 'Characters to return. Defaults to 20000.' },
        },
        required: ['fileId'],
      },
      async (args, exec) => {
        const id = requiredText(args, 'fileId')
        const signal = signalFor(exec)
        const meta = await api(`${DRIVE}/files/${encodeURIComponent(id)}?fields=name,mimeType`, { signal })
        const mime = String(meta.mimeType ?? '')
        const limit = Math.min(Math.max(Number(args.maxChars ?? MAX_OUTPUT), 500), MAX_OUTPUT)
        let text
        if (mime === 'application/vnd.google-apps.document') {
          text = await apiText(`${DRIVE}/files/${encodeURIComponent(id)}/export?mimeType=text/plain`, signal)
        } else if (mime === 'application/vnd.google-apps.spreadsheet') {
          text = await apiText(`${DRIVE}/files/${encodeURIComponent(id)}/export?mimeType=text/csv`, signal)
        } else if (mime.startsWith('text/') || mime === 'application/json') {
          text = await apiText(`${DRIVE}/files/${encodeURIComponent(id)}?alt=media`, signal)
        } else {
          throw new Error(`Cannot read ${mime || 'that file type'} as text. drive_read handles Google Docs, Google Sheets and text files only.`)
        }
        return clamp(`${meta.name} (${mime}):\n\n${text}`, limit)
      },
      { isConcurrencySafe: true },
    ))
  }

  // Close a consent listener that outlives the plugin's activation.
  ctx.effect(() => () => closePending())
}
