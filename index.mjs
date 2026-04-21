import 'dotenv/config';
import express from 'express';
import axios from 'axios';
import { query } from '@anthropic-ai/claude-agent-sdk';
import { getOAuthURL, exchangeCodeForToken, getValidUserToken } from './oauth.mjs';

const app = express();
app.use(express.json());

const {
  LARK_APP_ID,
  LARK_APP_SECRET,
  LARK_VERIFICATION_TOKEN,
  PORT = 3001,
} = process.env;

// ── Per-user session ────────────────────────────────────────────────────────
const userSessions = new Map(); // open_id -> sessionId

// ── Event dedup ─────────────────────────────────────────────────────────────
const seenEvents = new Map();
function isDuplicate(eventId) {
  if (seenEvents.has(eventId)) return true;
  seenEvents.set(eventId, Date.now());
  if (seenEvents.size > 200) {
    const cutoff = Date.now() - 300_000;
    for (const [k, v] of seenEvents) {
      if (v < cutoff) seenEvents.delete(k);
    }
  }
  return false;
}

// ── Tenant token cache ──────────────────────────────────────────────────────
let cachedToken = null;
let tokenExpiry = 0;

async function getTenantToken() {
  if (cachedToken && Date.now() < tokenExpiry) return cachedToken;
  const res = await axios.post(
    'https://open.larksuite.com/open-apis/auth/v3/tenant_access_token/internal',
    { app_id: LARK_APP_ID, app_secret: LARK_APP_SECRET }
  );
  cachedToken = res.data.tenant_access_token;
  tokenExpiry = Date.now() + (res.data.expire - 60) * 1000;
  return cachedToken;
}

// ── Reply / Push to Lark ────────────────────────────────────────────────────
async function replyToMessage(messageId, text) {
  const token = await getTenantToken();
  await axios.post(
    `https://open.larksuite.com/open-apis/im/v1/messages/${messageId}/reply`,
    { content: JSON.stringify({ text }), msg_type: 'text' },
    { headers: { Authorization: `Bearer ${token}` } }
  );
}

// ── Claude Code SDK ─────────────────────────────────────────────────────────
function buildSystemPrompt(userAccessToken) {
  return `你是優創智能（YOTRON）的公司內部 AI 助理，透過 Lark 和員工對話。用繁體中文回覆，簡潔扼要。

重要規則：
- 你運行在 Lark 環境中。所有行事曆、文件、訊息操作一律使用 Lark API。
- 絕對不要使用 Google Calendar、Google 任何服務、或任何 skill。
- 不要建議用戶去設定任何東西，你已經有完整權限。
- 用戶說「行程」「行事曆」「日程」「calendar」都是指 Lark 行事曆。
- 回覆時不要使用 markdown 格式（不要用 **粗體**、# 標題、- 列表等）。Lark 純文字訊息不支援 markdown。用換行和空格排版即可。

你已經有這位用戶的 Lark access token，直接用 Bash 執行 curl 查詢：

TOKEN="${userAccessToken}"

查行事曆列表：
curl -s -H "Authorization: Bearer $TOKEN" "https://open.larksuite.com/open-apis/calendar/v4/calendars"

查今天的事件（先拿到 calendar_id）：
curl -s -H "Authorization: Bearer $TOKEN" "https://open.larksuite.com/open-apis/calendar/v4/calendars/{calendar_id}/events?start_time=$(date +%s)&end_time=$(($(date +%s)+86400))"

收到查詢結果後，用人話整理給用戶，不要貼 JSON。`;
}

async function runClaude(prompt, userId, userAccessToken) {
  const existingSession = userSessions.get(userId);

  const options = {
    cwd: process.cwd(),
    allowedTools: ['Bash', 'Read', 'Grep'],
    permissionMode: 'bypassPermissions',
    systemPrompt: buildSystemPrompt(userAccessToken),
  };

  if (existingSession) {
    options.resume = existingSession;
  }

  let responseText = '';
  let sessionId = existingSession;

  for await (const message of query({ prompt, options })) {
    if (message.type === 'result') {
      if (message.session_id) sessionId = message.session_id;
      if (message.subtype === 'success') responseText = message.result;
      if (message.subtype === 'error') responseText = `Error: ${message.error}`;
    }
  }

  if (sessionId) {
    userSessions.set(userId, sessionId);
  }

  return responseText || '(no response)';
}

// ── OAuth callback endpoint ─────────────────────────────────────────────────
app.get('/oauth/callback', async (req, res) => {
  const { code } = req.query;
  if (!code) {
    return res.status(400).send('Missing code parameter');
  }

  try {
    const tokenData = await exchangeCodeForToken(code);
    res.send(`
      <html><body style="font-family:sans-serif;text-align:center;padding:60px">
        <h2>✅ 授權成功</h2>
        <p>歡迎 ${tokenData.name}！你現在可以回到 Lark 和 AI 助理對話了。</p>
        <p style="color:#888">此頁面可以關閉。</p>
      </body></html>
    `);
  } catch (err) {
    console.error('[OAuth] Error:', err.message);
    res.status(500).send(`授權失敗：${err.message}`);
  }
});

// ── Webhook endpoint ────────────────────────────────────────────────────────
app.post('/webhook', async (req, res) => {
  const body = req.body;

  if (body.encrypt) {
    return res.json({ code: 0 });
  }

  if (body.type === 'url_verification' || body.challenge) {
    return res.json({ challenge: body.challenge });
  }

  const token = body.token || body.header?.token;
  if (LARK_VERIFICATION_TOKEN && token !== LARK_VERIFICATION_TOKEN) {
    return res.status(403).json({ error: 'Invalid token' });
  }

  // Respond immediately
  res.json({ code: 0 });

  const eventId = body.header?.event_id;
  if (eventId && isDuplicate(eventId)) {
    console.log('[DEDUP]', eventId);
    return;
  }

  const event = body.event;
  if (!event?.message) return;

  const msg = event.message;
  if (msg.message_type !== 'text') return;
  if (event.sender?.sender_type === 'bot') return;

  const rawText = JSON.parse(msg.content).text || '';
  const prompt = rawText.replace(/<at[^>]*>.*?<\/at>/g, '').trim();
  if (!prompt) return;

  const userId = event.sender?.sender_id?.open_id || 'unknown';

  // ── Check user token ──────────────────────────────────────────────────
  const userAccessToken = await getValidUserToken(userId);

  if (!userAccessToken) {
    // No token → send OAuth link
    const redirectUri = `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers['x-forwarded-host'] || req.headers.host}/oauth/callback`;
    const authURL = getOAuthURL(redirectUri, userId);
    console.log(`[OAuth] No token for ${userId}, sending auth link`);
    await replyToMessage(msg.message_id,
      `👋 你好！我是你的 AI 助理。\n\n首次使用需要授權，請點擊以下連結：\n${authURL}\n\n授權後回來跟我說話就好！`
    );
    return;
  }

  // ── Has token → run Claude ────────────────────────────────────────────
  console.log(`[Lark] user=${userId} session=${userSessions.has(userId) ? 'resume' : 'new'} prompt="${prompt}"`);

  try {
    const reply = await runClaude(prompt, userId, userAccessToken);
    console.log(`[Claude] reply (${reply.length} chars): ${reply.slice(0, 80)}...`);
    await replyToMessage(msg.message_id, reply);
  } catch (err) {
    console.error('[Claude] error:', err.message);
    await replyToMessage(msg.message_id, `Error: ${err.message}`);
  }
});

// ── Start ───────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`Lark Claude Bot listening on http://localhost:${PORT}`);
  console.log('Routes: POST /webhook, GET /oauth/callback');
  console.log('Features: per-user OAuth, persistent sessions, auto-refresh');
});
