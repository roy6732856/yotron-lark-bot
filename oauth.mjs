import fs from 'fs';
import path from 'path';
import axios from 'axios';

const TOKEN_FILE = path.join(import.meta.dirname, 'data', 'tokens.json');
const LARK_BASE = 'https://open.larksuite.com';

const {
  LARK_APP_ID,
  LARK_APP_SECRET,
} = process.env;

// ── Token storage (JSON file for POC) ───────────────────────────────────────

function loadTokens() {
  try {
    return JSON.parse(fs.readFileSync(TOKEN_FILE, 'utf8'));
  } catch {
    return {};
  }
}

function saveTokens(tokens) {
  fs.writeFileSync(TOKEN_FILE, JSON.stringify(tokens, null, 2));
}

export function getUserToken(openId) {
  const tokens = loadTokens();
  return tokens[openId] || null;
}

function setUserToken(openId, tokenData) {
  const tokens = loadTokens();
  tokens[openId] = tokenData;
  saveTokens(tokens);
}

// ── OAuth URL ───────────────────────────────────────────────────────────────

export function getOAuthURL(redirectUri, state) {
  const params = new URLSearchParams({
    app_id: LARK_APP_ID,
    redirect_uri: redirectUri,
    state: state || '',
  });
  return `${LARK_BASE}/open-apis/authen/v1/authorize?${params}`;
}

// ── Exchange auth code for user_access_token ────────────────────────────────

export async function exchangeCodeForToken(code) {
  // First get app_access_token
  const appTokenRes = await axios.post(
    `${LARK_BASE}/open-apis/auth/v3/app_access_token/internal`,
    { app_id: LARK_APP_ID, app_secret: LARK_APP_SECRET }
  );
  const appAccessToken = appTokenRes.data.app_access_token;

  // Exchange code for user token
  const res = await axios.post(
    `${LARK_BASE}/open-apis/authen/v1/oidc/access_token`,
    { grant_type: 'authorization_code', code },
    { headers: { Authorization: `Bearer ${appAccessToken}` } }
  );

  const d = res.data.data;
  if (!d?.access_token) {
    throw new Error(`OAuth failed: ${JSON.stringify(res.data)}`);
  }

  // Fetch user info to get open_id and name
  const userInfoRes = await axios.get(
    `${LARK_BASE}/open-apis/authen/v1/user_info`,
    { headers: { Authorization: `Bearer ${d.access_token}` } }
  );
  const userInfo = userInfoRes.data.data || {};

  const openId = userInfo.open_id || d.open_id;
  const name = userInfo.name || userInfo.en_name || d.name || d.en_name || 'unknown';

  if (!openId) {
    throw new Error(`Cannot determine open_id: ${JSON.stringify({ tokenData: d, userInfo })}`);
  }

  const tokenData = {
    access_token: d.access_token,
    refresh_token: d.refresh_token,
    expires_at: Date.now() + (d.expires_in - 60) * 1000,
    refresh_expires_at: Date.now() + (d.refresh_expires_in - 60) * 1000,
    open_id: openId,
    name,
  };

  setUserToken(openId, tokenData);
  console.log(`[OAuth] Token saved for ${name} (${openId})`);

  return tokenData;
}

// ── Refresh token ───────────────────────────────────────────────────────────

async function refreshUserToken(openId) {
  const existing = getUserToken(openId);
  if (!existing?.refresh_token) throw new Error('No refresh token');

  const appTokenRes = await axios.post(
    `${LARK_BASE}/open-apis/auth/v3/app_access_token/internal`,
    { app_id: LARK_APP_ID, app_secret: LARK_APP_SECRET }
  );
  const appAccessToken = appTokenRes.data.app_access_token;

  const res = await axios.post(
    `${LARK_BASE}/open-apis/authen/v1/oidc/refresh_access_token`,
    { grant_type: 'refresh_token', refresh_token: existing.refresh_token },
    { headers: { Authorization: `Bearer ${appAccessToken}` } }
  );

  const d = res.data.data;
  if (!d?.access_token) {
    throw new Error(`Refresh failed: ${JSON.stringify(res.data)}`);
  }

  const tokenData = {
    access_token: d.access_token,
    refresh_token: d.refresh_token,
    expires_at: Date.now() + (d.expires_in - 60) * 1000,
    refresh_expires_at: Date.now() + (d.refresh_expires_in - 60) * 1000,
    open_id: d.open_id,
    name: existing.name,
  };

  setUserToken(openId, tokenData);
  console.log(`[OAuth] Token refreshed for ${tokenData.name}`);

  return tokenData;
}

// ── Get valid user access token (auto-refresh) ──────────────────────────────

export async function getValidUserToken(openId) {
  const token = getUserToken(openId);
  if (!token) return null;

  // Token still valid
  if (Date.now() < token.expires_at) {
    return token.access_token;
  }

  // Try refresh
  if (token.refresh_token && Date.now() < token.refresh_expires_at) {
    try {
      const refreshed = await refreshUserToken(openId);
      return refreshed.access_token;
    } catch (err) {
      console.error(`[OAuth] Refresh failed for ${openId}:`, err.message);
      return null; // Will trigger re-auth
    }
  }

  // Both expired
  return null;
}
