// ============================================================================
// ScriptGuard CF — Script Protection API (anti-dump) untuk Cloudflare Workers
// ----------------------------------------------------------------------------
// Fitur:
//   - Endpoint API gaya Luarmor: /api/execute, /api/validate, /api/heartbeat
//   - Key system + HWID binding (1 key = 1 device)
//   - Anti-dump: payload terenkripsi stream-cipher per-request, nonce sekali
//     pakai, TTL 45 detik, loader tidak pernah menulis file ke disk
//   - Live player: sesi heartbeat (TTL 65s) tampil di panel admin
//   - Rate limit per-IP, admin panel + API lengkap
// Storage: Cloudflare KV (binding name: KV)
//
// Deploy cepat (tanpa tools): copy seluruh file ini ke Cloudflare Dashboard
// -> Workers & Pages -> Create Worker -> Edit Code -> paste -> Deploy.
// Lihat README.md untuk langkah lengkap.
// ============================================================================

const SETTINGS_KEY = 'settings';
const SCRIPT_PREFIX = 'script:';
const KEY_PREFIX = 'key:';
const SESS_PREFIX = 'sess:';
const NONCE_PREFIX = 'nonce:';
const ADM_PREFIX = 'adm:';
const RL_PREFIX = 'rl:';

const KEY_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // tanpa karakter membingungkan
const SESSION_TTL = 65;    // detik; heartbeat klien tiap 30s
const NONCE_TTL = 120;     // nonce anti-replay
const RESP_TTL = 45;       // payload hanya valid 45 detik

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,DELETE,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};

// ---------------------------------------------------------------------------
// Util
// ---------------------------------------------------------------------------
function now() { return Math.floor(Date.now() / 1000); }

function randHex(n) {
  const b = crypto.getRandomValues(new Uint8Array(n));
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

function randKey() {
  const b = crypto.getRandomValues(new Uint8Array(10));
  let out = '';
  for (let i = 0; i < 10; i++) {
    out += KEY_ALPHABET[b[i] % KEY_ALPHABET.length];
    if (i === 4) out += '-';
  }
  return 'SGU-' + out;
}

async function hmacHex(secret, msg) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  const u8 = new Uint8Array(sig);
  let hex = '';
  for (const b of u8) hex += b.toString(16).padStart(2, '0');
  return hex;
}

// djb2-xor 32-bit pada string ASCII (harus identik dengan strHash di loader.lua)
function strHash(s) {
  let h = 5381;
  for (let i = 0; i < s.length; i++) {
    h = ((h * 33) ^ s.charCodeAt(i)) >>> 0;
  }
  return h >>> 0;
}

// djb2-xor pada UTF-8 bytes (untuk checksum konten — cocok dengan Lua string.byte)
function strHashBytes(u8) {
  let h = 5381;
  for (let i = 0; i < u8.length; i++) {
    h = ((h * 33) ^ u8[i]) >>> 0;
  }
  return h >>> 0;
}

// ---------------------------------------------------------------------------
// Cipher anti-dump — HARUS identik dengan implementasi di loader.lua
// keystream: xorshift32, seed = strHash(key .. ":" .. nonce)
// ---------------------------------------------------------------------------
function buildEncryptedPayload(bytes, key, nonce) {
  let seed = strHash(key + ':' + nonce);
  if (seed === 0) seed = 0x9E3779B9;
  const out = new Uint8Array(bytes.length);
  let s = seed >>> 0;
  for (let i = 0; i < bytes.length; i++) {
    s ^= s << 13; s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5;  s >>>= 0;
    out[i] = bytes[i] ^ (s & 0xFF);
  }
  let bin = '';
  const CHUNK = 8192;
  for (let i = 0; i < out.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, out.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS },
  });
}

async function readJson(req) {
  try {
    const t = await req.text();
    return t ? JSON.parse(t) : {};
  } catch {
    return null;
  }
}

async function rateLimited(env, ip, bucket, limit) {
  const minute = Math.floor(now() / 60);
  const k = `${RL_PREFIX}${ip}:${bucket}:${minute}`;
  const cur = parseInt((await env.KV.get(k)) || '0', 10);
  if (cur >= limit) return true;
  await env.KV.put(k, String(cur + 1), { expirationTtl: 60 });
  return false;
}

async function getSettings(env) {
  return await env.KV.get(SETTINGS_KEY, 'json');
}

// ---------------------------------------------------------------------------
// Validasi key (dipakai execute/validate/heartbeat)
// ---------------------------------------------------------------------------
async function loadKeyRecord(env, secret, key) {
  const hk = await hmacHex(secret, key);
  const kd = await env.KV.get(KEY_PREFIX + hk, 'json');
  return { kd, hk };
}

function keyError(kd) {
  if (!kd) return { code: 'KEY_NOT_FOUND', msg: 'Key tidak ditemukan', status: 404 };
  if (kd.status === 'banned') return { code: 'BANNED', msg: 'Key kamu diblokir', status: 403 };
  if (now() > kd.expires_at) return { code: 'EXPIRED', msg: 'Key sudah kedaluwarsa', status: 403 };
  return null;
}

// ---------------------------------------------------------------------------
// API publik (untuk executor / loader)
// ---------------------------------------------------------------------------
async function executeScript(env, body, ip) {
  const settings = await getSettings(env);
  if (!settings) return json({ ok: false, error: 'NOT_INITIALIZED', message: 'Server belum di-setup. Buka /admin' }, 503);
  if (!body || !body.key || !body.hwid)
    return json({ ok: false, error: 'BAD_REQUEST', message: 'key dan hwid wajib diisi' }, 400);

  const { kd, hk } = await loadKeyRecord(env, settings.secret, String(body.key));
  const err = keyError(kd);
  if (err) return json({ ok: false, error: err.code, message: err.msg }, err.status);

  if (!kd.hwid) {
    kd.hwid = String(body.hwid); // bind pertama kali
  } else if (kd.hwid !== String(body.hwid)) {
    return json({ ok: false, error: 'HWID_MISMATCH', message: 'HWID tidak cocok. Minta admin reset HWID.' }, 403);
  }

  const script = await env.KV.get(SCRIPT_PREFIX + kd.script_id, 'json');
  if (!script) return json({ ok: false, error: 'SCRIPT_MISSING', message: 'Script sudah dihapus dari server' }, 404);

  // nonce sekali pakai (anti-replay / anti-dump ulang response)
  const nonce = randHex(12);
  if ((await env.KV.get(NONCE_PREFIX + nonce)) !== null)
    return json({ ok: false, error: 'REPLAY', message: 'Nonce dipakai ulang' }, 409);
  await env.KV.put(NONCE_PREFIX + nonce, '1', { expirationTtl: NONCE_TTL });

  const bytes = new TextEncoder().encode(script.content);
  const d = buildEncryptedPayload(bytes, String(body.key), nonce);
  const c = strHashBytes(bytes);
  const exp = now() + RESP_TTL;

  kd.last_used = now();
  kd.uses = (kd.uses || 0) + 1;
  await env.KV.put(KEY_PREFIX + hk, JSON.stringify(kd));
  await env.KV.put(
    SESS_PREFIX + hk,
    JSON.stringify({ key: kd.key || body.key, hwid: kd.hwid, ip, last: now(), script: script.name }),
    { expirationTtl: SESSION_TTL }
  );

  // d = payload terenkripsi; n = nonce; e = kedaluwarsa (unix); c = checksum
  return json({ ok: true, n: nonce, e: exp, d, c });
}

async function validateKey(env, body) {
  const settings = await getSettings(env);
  if (!settings) return json({ ok: false, error: 'NOT_INITIALIZED' }, 503);
  if (!body || !body.key) return json({ ok: false, error: 'BAD_REQUEST' }, 400);
  const { kd } = await loadKeyRecord(env, settings.secret, String(body.key));
  const err = keyError(kd);
  if (err) return json({ ok: false, error: err.code, message: err.msg }, err.status);
  const script = await env.KV.get(SCRIPT_PREFIX + kd.script_id, 'json');
  return json({ ok: true, expires_at: kd.expires_at, script: script ? script.name : null, hwid_bound: !!kd.hwid });
}

async function heartbeat(env, body, ip) {
  const settings = await getSettings(env);
  if (!settings) return json({ ok: false, error: 'NOT_INITIALIZED' }, 503);
  if (!body || !body.key || !body.hwid) return json({ ok: false, error: 'BAD_REQUEST' }, 400);
  const { kd, hk } = await loadKeyRecord(env, settings.secret, String(body.key));
  const err = keyError(kd);
  if (err) return json({ ok: false, error: err.code }, err.status);
  if (kd.hwid && kd.hwid !== String(body.hwid))
    return json({ ok: false, error: 'HWID_MISMATCH' }, 403);
  await env.KV.put(
    SESS_PREFIX + hk,
    JSON.stringify({ key: kd.key || body.key, hwid: kd.hwid || String(body.hwid), ip, last: now() }),
    { expirationTtl: SESSION_TTL }
  );
  return json({ ok: true });
}

// ---------------------------------------------------------------------------
// Admin API
// ---------------------------------------------------------------------------
async function requireAdmin(env, req) {
  const auth = req.headers.get('Authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token) return null;
  const sess = await env.KV.get(ADM_PREFIX + token, 'json');
  if (!sess || sess.exp < now()) return null;
  return true;
}

async function adminRoute(req, env, path, ip) {
  const body = req.method === 'POST' ? (await readJson(req)) || {} : {};
  const settings = await getSettings(env);

  // --- rute tanpa auth ---
  if (path === '/admin/status' && req.method === 'GET')
    return json({ ok: true, initialized: !!settings });

  if (path === '/admin/setup' && req.method === 'POST') {
    if (settings) return json({ ok: false, error: 'ALREADY_INITIALIZED', message: 'Server sudah di-setup' }, 409);
    if (!body.password || String(body.password).length < 6)
      return json({ ok: false, error: 'BAD_REQUEST', message: 'Password minimal 6 karakter' }, 400);
    const secret = randHex(32);
    const adminHash = await hmacHex(secret, String(body.password));
    await env.KV.put(SETTINGS_KEY, JSON.stringify({ secret, adminHash, init: true, created: now() }));
    return json({ ok: true, message: 'Setup berhasil. Silakan login.' });
  }

  if (path === '/admin/login' && req.method === 'POST') {
    if (!settings) return json({ ok: false, error: 'NOT_INITIALIZED', message: 'Buka /admin untuk setup dulu' }, 400);
    if (await rateLimited(env, ip, 'login', 10))
      return json({ ok: false, error: 'RATE_LIMITED', message: 'Terlalu banyak percobaan login' }, 429);
    const h = await hmacHex(settings.secret, String(body.password || ''));
    if (h !== settings.adminHash) return json({ ok: false, error: 'WRONG_PASSWORD' }, 401);
    const token = randHex(24);
    await env.KV.put(ADM_PREFIX + token, JSON.stringify({ exp: now() + 86400 }), { expirationTtl: 86400 });
    return json({ ok: true, token });
  }

  // --- rute dengan auth ---
  if (!(await requireAdmin(env, req)))
    return json({ ok: false, error: 'UNAUTHORIZED' }, 401);

  if (path === '/admin/logout' && req.method === 'POST') {
    const auth = req.headers.get('Authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    await env.KV.delete(ADM_PREFIX + token);
    return json({ ok: true });
  }

  if (path === '/admin/password' && req.method === 'POST') {
    const h = await hmacHex(settings.secret, String(body.current || ''));
    if (h !== settings.adminHash) return json({ ok: false, error: 'WRONG_PASSWORD' }, 401);
    if (!body.next || String(body.next).length < 6)
      return json({ ok: false, error: 'BAD_REQUEST', message: 'Password baru minimal 6 karakter' }, 400);
    const adminHash = await hmacHex(settings.secret, String(body.next));
    await env.KV.put(SETTINGS_KEY, JSON.stringify({ ...settings, adminHash }));
    return json({ ok: true });
  }

  // ---- scripts ----
  if (path === '/admin/scripts' && req.method === 'GET') {
    const list = await env.KV.list({ prefix: SCRIPT_PREFIX });
    const out = [];
    for (const k of list.keys) {
      const s = await env.KV.get(k.name, 'json');
      if (s) out.push({ id: s.id, name: s.name, size: (s.content || '').length, created: s.created, updated: s.updated });
    }
    return json({ ok: true, scripts: out });
  }

  if (path === '/admin/scripts' && req.method === 'POST') {
    if (!body.name || !body.content) return json({ ok: false, error: 'BAD_REQUEST', message: 'name dan content wajib' }, 400);
    const id = body.id || randHex(6);
    const prev = body.id ? await env.KV.get(SCRIPT_PREFIX + id, 'json') : null;
    await env.KV.put(SCRIPT_PREFIX + id, JSON.stringify({
      id, name: String(body.name), content: String(body.content),
      created: prev ? prev.created : now(), updated: now(),
    }));
    return json({ ok: true, id });
  }

  if (path === '/admin/scripts/get' && req.method === 'GET') {
    const url = new URL(req.url);
    const id = url.searchParams.get('id');
    const s = id ? await env.KV.get(SCRIPT_PREFIX + id, 'json') : null;
    if (!s) return json({ ok: false, error: 'NOT_FOUND' }, 404);
    return json({ ok: true, script: s });
  }

  if (path === '/admin/scripts/delete' && req.method === 'POST') {
    if (!body.id) return json({ ok: false, error: 'BAD_REQUEST' }, 400);
    await env.KV.delete(SCRIPT_PREFIX + body.id);
    return json({ ok: true });
  }

  // ---- keys ----
  if (path === '/admin/keys' && req.method === 'POST') {
    if (!body.script_id) return json({ ok: false, error: 'BAD_REQUEST', message: 'script_id wajib' }, 400);
    const script = await env.KV.get(SCRIPT_PREFIX + body.script_id, 'json');
    if (!script) return json({ ok: false, error: 'SCRIPT_NOT_FOUND' }, 404);
    const days = Math.min(Math.max(parseInt(body.days || 30, 10), 1), 3650);
    const count = Math.min(Math.max(parseInt(body.count || 1, 10), 1), 50);
    const maxResets = Math.min(Math.max(parseInt(body.max_resets || 2, 10), 0), 10);
    const keys = [];
    for (let i = 0; i < count; i++) {
      let k = randKey();
      let hk = await hmacHex(settings.secret, k);
      while ((await env.KV.get(KEY_PREFIX + hk, 'json')) !== null) {
        k = randKey();
        hk = await hmacHex(settings.secret, k);
      }
      const rec = {
        key: k, script_id: script.id, script_name: script.name,
        hwid: null, status: 'active', expires_at: now() + days * 86400,
        resets_left: maxResets, created: now(), last_used: 0, uses: 0,
      };
      await env.KV.put(KEY_PREFIX + hk, JSON.stringify(rec));
      keys.push(k);
    }
    return json({ ok: true, keys, days });
  }

  if (path === '/admin/keys' && req.method === 'GET') {
    const list = await env.KV.list({ prefix: KEY_PREFIX });
    const out = [];
    for (const k of list.keys) {
      const kd = await env.KV.get(k.name, 'json');
      if (!kd) continue;
      const state = kd.status === 'banned' ? 'banned' : (now() > kd.expires_at ? 'expired' : 'active');
      out.push({
        key: kd.key, script_id: kd.script_id, script_name: kd.script_name || '',
        hwid: kd.hwid, status: kd.status, state,
        expires_at: kd.expires_at, resets_left: kd.resets_left,
        created: kd.created, last_used: kd.last_used, uses: kd.uses,
      });
    }
    out.sort((a, b) => b.created - a.created);
    return json({ ok: true, keys: out });
  }

  if (path === '/admin/keys/action' && req.method === 'POST') {
    if (!body.key || !body.action) return json({ ok: false, error: 'BAD_REQUEST' }, 400);
    const hk = await hmacHex(settings.secret, String(body.key));
    const kd = await env.KV.get(KEY_PREFIX + hk, 'json');
    if (!kd) return json({ ok: false, error: 'KEY_NOT_FOUND' }, 404);

    switch (body.action) {
      case 'ban':
        kd.status = 'banned'; break;
      case 'unban':
        kd.status = 'active'; break;
      case 'reset': {
        if (kd.resets_left <= 0) return json({ ok: false, error: 'NO_RESETS', message: 'Jatah reset HWID habis' }, 400);
        kd.hwid = null; kd.resets_left--; break;
      }
      case 'extend': {
        const days = Math.min(Math.max(parseInt(body.days || 30, 10), 1), 3650);
        const base = Math.max(kd.expires_at, now());
        kd.expires_at = base + days * 86400; break;
      }
      case 'delete': {
        await env.KV.delete(KEY_PREFIX + hk);
        await env.KV.delete(SESS_PREFIX + hk);
        return json({ ok: true });
      }
      default:
        return json({ ok: false, error: 'BAD_ACTION' }, 400);
    }
    await env.KV.put(KEY_PREFIX + hk, JSON.stringify(kd));
    return json({ ok: true });
  }

  // ---- live players & stats ----
  if (path === '/admin/live' && req.method === 'GET') {
    const list = await env.KV.list({ prefix: SESS_PREFIX });
    const out = [];
    for (const k of list.keys) {
      const s = await env.KV.get(k.name, 'json');
      if (s) out.push(s);
    }
    out.sort((a, b) => b.last - a.last);
    return json({ ok: true, sessions: out, time: now() });
  }

  if (path === '/admin/stats' && req.method === 'GET') {
    const [scripts, keys, sess] = await Promise.all([
      env.KV.list({ prefix: SCRIPT_PREFIX }),
      env.KV.list({ prefix: KEY_PREFIX }),
      env.KV.list({ prefix: SESS_PREFIX }),
    ]);
    let active = 0;
    for (const k of keys.keys) {
      const kd = await env.KV.get(k.name, 'json');
      if (kd && kd.status !== 'banned' && now() <= kd.expires_at) active++;
    }
    return json({
      ok: true,
      scripts: scripts.keys.length,
      keys_total: keys.keys.length,
      keys_active: active,
      live_players: sess.keys.length,
    });
  }

  return json({ ok: false, error: 'NOT_FOUND' }, 404);
}

// ---------------------------------------------------------------------------
// Loader endpoint — /api/loader?key=XXXX (menghasilkan loader.lua siap pakai)
// ---------------------------------------------------------------------------
const LOADER_TEMPLATE = String.raw`--[[
  ScriptGuard Loader (anti-dump)
  ------------------------------------------------
  Script tidak pernah ditulis ke disk (tanpa writefile).
  Payload terenkripsi per-request, nonce sekali pakai, TTL 45 detik.
]]

local KEY = "__KEY__"
local ENDPOINT = "__ENDPOINT__"

local PREFIX = "[ScriptGuard] "

-- ============================================================
-- INTERNAL (jangan diubah kecuali tahu apa yang kamu lakukan)
-- ============================================================

local HttpService = game:GetService("HttpService")
local Players = game:GetService("Players")

-- guard: cegah loader dijalankan dua kali di environment sama
if getgenv then
  local genv = getgenv()
  if genv.__SGU_LOADED then
    print(PREFIX .. "Loader sudah dijalankan di sesi ini.")
    return
  end
  genv.__SGU_LOADED = true
end

-- ---- HTTP ----
local requestFunc = (syn and syn.request) or (http and http.request) or http_request or request
if typeof(requestFunc) ~= "function" then
  error(PREFIX .. "Executor kamu tidak mendukung request(). Gunakan executor lain.")
end

local function getHWID()
  local ok, v = pcall(function()
    return gethwid and gethwid()
  end)
  if ok and v and #tostring(v) > 0 then return tostring(v) end
  local ok2, v2 = pcall(function()
    return identifyexecutor and identifyexecutor()
  end)
  if ok2 and v2 then return tostring(v2) .. "-" .. tostring(Players.LocalPlayer.UserId) end
  return "unknown-" .. tostring(Players.LocalPlayer.UserId)
end

-- ---- Base64 decode ----
local b64decode
if crypt and crypt.base64decode then
  b64decode = function(s) return crypt.base64decode(s) end
elseif base64 and base64.decode then
  b64decode = function(s) return base64.decode(s) end
else
  local B64CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  local lookup = {}
  for i = 1, #B64CHARS do lookup[B64CHARS:sub(i, i)] = i - 1 end
  b64decode = function(s)
    s = s:gsub("[^A-Za-z0-9+/]", "")
    local out = {}
    local buf, bits = 0, 0
    for i = 1, #s do
      local v = lookup[s:sub(i, i)]
      if v then
        buf = buf * 64 + v
        bits = bits + 6
        if bits >= 8 then
          bits = bits - 8
          out[#out + 1] = string.char(math.floor(buf / 2 ^ bits))
          buf = buf % 2 ^ bits
        end
      end
    end
    return table.concat(out)
  end
end

-- ---- Hash & cipher (harus sama dengan server) ----
local function strHash(s)
  local h = 5381
  for i = 1, #s do
    h = bit32.bxor(h * 33, string.byte(s, i))
  end
  return h
end

local function decryptPayload(enc64, key, nonce)
  local data = b64decode(enc64)
  local seed = strHash(key .. ":" .. nonce)
  if seed == 0 then seed = 2654435769 end
  local s = seed
  local t = {}
  for i = 1, #data do
    s = bit32.bxor(s, bit32.lshift(s, 13))
    s = bit32.bxor(s, bit32.rshift(s, 17))
    s = bit32.bxor(s, bit32.lshift(s, 5))
    t[i] = string.char(bit32.bxor(string.byte(data, i), s % 256))
  end
  return table.concat(t)
end

-- ---- API call ----
local function apiCall(path, payload)
  local res = requestFunc({
    Url = ENDPOINT .. path,
    Method = "POST",
    Headers = { ["Content-Type"] = "application/json" },
    Body = HttpService:JSONEncode(payload),
  })
  local body = res.Body or res.body or ""
  local ok, data = pcall(function() return HttpService:JSONDecode(body) end)
  if ok and data then return data end
  return { ok = false, error = "BAD_RESPONSE", message = "Respon server tidak valid: " .. tostring(body) }
end

-- ---- Main ----
local hwid = getHWID()

local resp = apiCall("/api/execute", { key = KEY, hwid = hwid })
if not resp.ok then
  error(PREFIX .. "Gagal: " .. tostring(resp.message or resp.error or "UNKNOWN"), 0)
end

-- cek TTL (payload kedaluwarsa = kemungkinan replay/dump)
if os.time() > (resp.e or 0) + 5 then
  error(PREFIX .. "Payload kedaluwarsa (TTL). Jalankan ulang loader.", 0)
end

local plain = decryptPayload(resp.d, KEY, resp.n)
if strHash(plain) ~= resp.c then
  error(PREFIX .. "Integritas payload gagal (checksum). Jalankan ulang loader.", 0)
end

-- heartbeat -> live player di panel admin
task.spawn(function()
  while true do
    task.wait(30)
    pcall(function()
      apiCall("/api/heartbeat", { key = KEY, hwid = hwid })
    end)
  end
end)

-- eksekusi: source hanya hidup di memori, lalu dibersihkan
local chunk, err = loadstring(plain, "=ScriptGuard")
plain = nil
if not chunk then
  error(PREFIX .. "Gagal memuat script: " .. tostring(err), 0)
end
pcall(function() collectgarbage("collect") end)

local ok2, runErr = pcall(chunk)
if not ok2 then
  warn(PREFIX .. "Script error: " .. tostring(runErr))
end
`;

function loaderEndpoint(url) {
  const key = url.searchParams.get('key') || 'ISI_KEY_DISINI';
  const lua = LOADER_TEMPLATE.replace('__ENDPOINT__', url.origin).replace('__KEY__', key);
  return new Response(lua, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Content-Disposition': 'attachment; filename="loader.lua"',
      ...CORS,
    },
  });
}

// ---------------------------------------------------------------------------
// Admin panel (HTML)
// ---------------------------------------------------------------------------
const PANEL_HTML = `<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ScriptGuard — Panel</title>
<style>
:root{--bg:#0b0f1a;--panel:#111827;--panel2:#182238;--border:#24304d;--text:#e5e7eb;--muted:#8f9bb3;--accent:#6366f1;--accent2:#8b5cf6;--ok:#34d399;--bad:#f87171;--warn:#fbbf24}
*{box-sizing:border-box;margin:0;padding:0}
body{background:radial-gradient(1200px 600px at 70% -10%,#1e1b4b55,transparent),var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,-apple-system,sans-serif;min-height:100vh}
a{color:var(--accent);text-decoration:none}
.wrap{max-width:1100px;margin:0 auto;padding:24px 16px 60px}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.logo{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,var(--accent),var(--accent2));display:flex;align-items:center;justify-content:center;font-weight:800;font-size:18px;color:#fff}
h1{font-size:20px}
.sub{color:var(--muted);font-size:13px;margin-bottom:24px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:22px;margin-bottom:18px}
.tabs{display:flex;gap:8px;margin-bottom:18px;flex-wrap:wrap}
.tab{padding:9px 16px;border-radius:10px;border:1px solid var(--border);background:var(--panel);color:var(--muted);cursor:pointer;font-size:14px}
.tab.on{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;border-color:transparent}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.stat{background:var(--panel2);border:1px solid var(--border);border-radius:12px;padding:16px}
.stat .n{font-size:26px;font-weight:700}
.stat .l{color:var(--muted);font-size:12px;margin-top:4px}
h2{font-size:15px;margin-bottom:14px;color:#c7d2fe}
label{display:block;font-size:12px;color:var(--muted);margin:10px 0 4px}
input,select,textarea{width:100%;background:#0d1424;border:1px solid var(--border);color:var(--text);border-radius:8px;padding:9px 12px;font-size:14px;outline:none;font-family:inherit}
input:focus,select:focus,textarea:focus{border-color:var(--accent)}
textarea{min-height:140px;font-family:Consolas,monospace;font-size:13px;resize:vertical}
button{cursor:pointer;border:none;border-radius:8px;padding:9px 16px;font-size:14px;font-weight:600;color:#fff;background:linear-gradient(135deg,var(--accent),var(--accent2))}
button.ghost{background:transparent;border:1px solid var(--border);color:var(--text)}
button.mini{padding:4px 10px;font-size:12px;border-radius:6px}
button.danger{background:linear-gradient(135deg,#ef4444,#b91c1c)}
button.okbtn{background:linear-gradient(135deg,#10b981,#059669)}
.row{display:flex;gap:10px;align-items:end;flex-wrap:wrap}
.row>div{flex:1;min-width:120px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--muted);text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);font-weight:600;white-space:nowrap}
td{padding:9px 10px;border-bottom:1px solid #1b2440;vertical-align:middle}
tr:hover td{background:#141d33}
.mono{font-family:Consolas,monospace;color:#c7d2fe}
.badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700}
.b-ok{background:#052e2366;color:var(--ok);border:1px solid #10b98155}
.b-bad{background:#451a1a66;color:var(--bad);border:1px solid #ef444455}
.b-mut{background:#1f293766;color:var(--muted);border:1px solid #4b556355}
.b-warn{background:#42200b66;color:var(--warn);border:1px solid #f59e0b55}
.center{max-width:420px;margin:8vh auto 0}
#toast{position:fixed;bottom:20px;right:20px;background:var(--panel2);border:1px solid var(--border);border-left:4px solid var(--accent);padding:12px 18px;border-radius:10px;font-size:13px;display:none;z-index:99;max-width:340px}
.small{font-size:12px;color:var(--muted)}
.genbox{background:#0d1424;border:1px dashed var(--accent);border-radius:10px;padding:12px;font-family:Consolas,monospace;font-size:13px;white-space:pre-wrap;word-break:break-all;margin-top:12px;cursor:pointer}
.hidden{display:none!important}
.actions{display:flex;gap:6px;flex-wrap:wrap}
.empty{color:var(--muted);font-size:13px;padding:14px;text-align:center}
.pill{font-size:11px;color:var(--muted)}
@media(max-width:640px){.card{padding:14px}.hide-mobile{display:none}}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand"><div class="logo">SG</div><div><h1>ScriptGuard</h1><div class="pill">API anti-dump · Cloudflare Workers</div></div></div>

  <!-- SETUP -->
  <div id="viewSetup" class="hidden center"><div class="card">
    <h2>Setup Awal</h2>
    <p class="small" style="margin-bottom:8px">Buat password admin (minimal 6 karakter). Password ini dipakai untuk login panel.</p>
    <label>Password admin</label><input id="setupPass" type="password">
    <label>Ulangi password</label><input id="setupPass2" type="password">
    <div style="margin-top:14px"><button onclick="doSetup()">Setup Sekarang</button></div>
  </div></div>

  <!-- LOGIN -->
  <div id="viewLogin" class="hidden center"><div class="card">
    <h2>Login Admin</h2>
    <label>Password</label><input id="loginPass" type="password" onkeydown="if(event.key==='Enter')doLogin()">
    <div style="margin-top:14px"><button onclick="doLogin()">Masuk</button></div>
  </div></div>

  <!-- APP -->
  <div id="viewApp" class="hidden">
    <div class="tabs">
      <div class="tab on" data-tab="dash" onclick="showTab('dash')">Dashboard</div>
      <div class="tab" data-tab="scripts" onclick="showTab('scripts')">Scripts</div>
      <div class="tab" data-tab="keys" onclick="showTab('keys')">Keys</div>
      <div style="flex:1"></div>
      <div class="tab" onclick="doLogout()">Keluar</div>
    </div>

    <div id="tabDash">
      <div class="card">
        <div class="grid">
          <div class="stat"><div class="n" id="stScripts">0</div><div class="l">Scripts</div></div>
          <div class="stat"><div class="n" id="stKeys">0</div><div class="l">Total Keys</div></div>
          <div class="stat"><div class="n" id="stActive">0</div><div class="l">Keys Aktif</div></div>
          <div class="stat"><div class="n" id="stLive" style="color:var(--ok)">0</div><div class="l">Live Players</div></div>
        </div>
      </div>
      <div class="card">
        <h2>Live Players <span class="small">(online ~65 detik terakhir)</span></h2>
        <div style="overflow-x:auto"><table id="liveTable"><thead><tr><th>Key</th><th>Script</th><th>HWID</th><th class="hide-mobile">IP</th><th>Last Seen</th></tr></thead><tbody></tbody></table></div>
        <div id="liveEmpty" class="empty hidden">Belum ada pemain online.</div>
      </div>
    </div>

    <div id="tabScripts" class="hidden">
      <div class="card">
        <h2>Tambah / Edit Script</h2>
        <label>Nama script</label><input id="scName" placeholder="Contoh: MyHub v1">
        <label>Isi script (Lua)</label><textarea id="scContent" placeholder="-- paste source script kamu di sini (akan dilindungi oleh sistem)"></textarea>
        <div class="row" style="margin-top:12px">
          <button onclick="saveScript()">Simpan</button>
          <button class="ghost" onclick="clearScForm()">Reset Form</button>
        </div>
        <input type="hidden" id="scId">
      </div>
      <div class="card">
        <h2>Daftar Script</h2>
        <div style="overflow-x:auto"><table id="scTable"><thead><tr><th>Nama</th><th>Ukuran</th><th class="hide-mobile">Dibuat</th><th>Aksi</th></tr></thead><tbody></tbody></table></div>
        <div id="scEmpty" class="empty hidden">Belum ada script.</div>
      </div>
    </div>

    <div id="tabKeys" class="hidden">
      <div class="card">
        <h2>Buat Key</h2>
        <div class="row">
          <div><label>Script</label><select id="kScript"></select></div>
          <div><label>Durasi (hari)</label><input id="kDays" type="number" value="30" min="1"></div>
          <div><label>Jumlah</label><input id="kCount" type="number" value="1" min="1" max="50"></div>
          <div><label>Max reset HWID</label><input id="kResets" type="number" value="2" min="0" max="10"></div>
          <button onclick="genKeys()">Generate</button>
        </div>
        <div id="genResult" class="genbox hidden" title="Klik untuk copy"></div>
      </div>
      <div class="card">
        <h2>Daftar Key</h2>
        <label>Cari</label><input id="kSearch" placeholder="cari key / script / hwid..." oninput="renderKeys()">
        <div style="overflow-x:auto;margin-top:10px"><table id="kTable"><thead><tr><th>Key</th><th>Script</th><th>Status</th><th class="hide-mobile">HWID</th><th class="hide-mobile">Reset</th><th>Expire</th><th class="hide-mobile">Last Used</th><th>Aksi</th></tr></thead><tbody></tbody></table></div>
        <div id="kEmpty" class="empty hidden">Belum ada key.</div>
      </div>
    </div>
  </div>
</div>
<div id="toast"></div>

<script>
var token = localStorage.getItem('sg_token') || '';
var keysCache = [];
var liveTimer = null;

function toast(msg, good) {
  var t = document.getElementById('toast');
  t.textContent = msg;
  t.style.borderLeftColor = good === false ? 'var(--bad)' : 'var(--ok)';
  t.style.display = 'block';
  clearTimeout(t._h);
  t._h = setTimeout(function(){ t.style.display = 'none'; }, 3500);
}
function api(path, method, body) {
  var opts = { method: method || 'GET', headers: { 'Content-Type': 'application/json' } };
  if (token) opts.headers['Authorization'] = 'Bearer ' + token;
  if (body) opts.body = JSON.stringify(body);
  return fetch(path, opts).then(function(r) {
    return r.json().then(function(j) { j._status = r.status; return j; });
  });
}
function esc(s) { return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
function fmtTime(ts) {
  if (!ts) return '-';
  var d = new Date(ts * 1000);
  return d.toLocaleDateString() + ' ' + d.toLocaleTimeString();
}
function fmtDur(sec) {
  if (sec <= 0) return 'expired';
  var d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600);
  return d > 0 ? d + 'h ' + h + 'j' : h + 'j ' + Math.floor((sec % 3600) / 60) + 'm';
}
function copy(txt) {
  navigator.clipboard.writeText(txt).then(function(){ toast('Tersalin ke clipboard'); });
}

// ---------- auth flow ----------
function init() {
  api('/admin/status').then(function(j) {
    if (!j.initialized) {
      show('viewSetup'); return;
    }
    if (!token) { show('viewLogin'); return; }
    api('/admin/stats').then(function(s) {
      if (s.ok) enterApp(); else { localStorage.removeItem('sg_token'); token=''; show('viewLogin'); }
    });
  });
}
function show(id) {
  ['viewSetup','viewLogin','viewApp'].forEach(function(v) {
    document.getElementById(v).classList.toggle('hidden', v !== id);
  });
}
function doSetup() {
  var p = document.getElementById('setupPass').value;
  if (p !== document.getElementById('setupPass2').value) return toast('Password tidak sama', false);
  api('/admin/setup','POST',{password:p}).then(function(j) {
    if (j.ok) { toast('Setup berhasil, silakan login'); show('viewLogin'); }
    else toast(j.message || j.error, false);
  });
}
function doLogin() {
  api('/admin/login','POST',{password:document.getElementById('loginPass').value}).then(function(j) {
    if (!j.ok) return toast('Password salah', false);
    token = j.token; localStorage.setItem('sg_token', token);
    enterApp();
  });
}
function doLogout() {
  api('/admin/logout','POST').catch(function(){});
  localStorage.removeItem('sg_token'); token = '';
  location.reload();
}
function enterApp() {
  show('viewApp');
  loadStats(); loadLive(); loadScripts(); loadKeys();
  if (liveTimer) clearInterval(liveTimer);
  liveTimer = setInterval(function(){ loadStats(); loadLive(); }, 10000);
}

// ---------- tabs ----------
function showTab(name) {
  document.querySelectorAll('.tab[data-tab]').forEach(function(t) {
    t.classList.toggle('on', t.getAttribute('data-tab') === name);
  });
  ['tabDash','tabScripts','tabKeys'].forEach(function(id) {
    document.getElementById(id).classList.toggle('hidden', id !== 'tab' + name.charAt(0).toUpperCase() + name.slice(1));
  });
}

// ---------- dashboard ----------
function loadStats() {
  api('/admin/stats').then(function(j) {
    if (!j.ok) return;
    document.getElementById('stScripts').textContent = j.scripts;
    document.getElementById('stKeys').textContent = j.keys_total;
    document.getElementById('stActive').textContent = j.keys_active;
    document.getElementById('stLive').textContent = j.live_players;
  });
}
function loadLive() {
  api('/admin/live').then(function(j) {
    if (!j.ok) return;
    var tb = document.querySelector('#liveTable tbody');
    var rows = '';
    (j.sessions || []).forEach(function(s) {
      var ago = Math.max(0, j.time - s.last);
      rows += '<tr><td class="mono">' + esc(s.key) + '</td><td>' + esc(s.script || '-') + '</td><td class="mono small">' + esc(String(s.hwid||'').slice(0,18)) + '</td><td class="hide-mobile mono small">' + esc(s.ip||'-') + '</td><td>' + ago + 's lalu</td></tr>';
    });
    tb.innerHTML = rows;
    document.getElementById('liveEmpty').classList.toggle('hidden', (j.sessions||[]).length > 0);
  });
}

// ---------- scripts ----------
function loadScripts() {
  api('/admin/scripts').then(function(j) {
    if (!j.ok) return;
    var tb = document.querySelector('#scTable tbody');
    var rows = '', sel = '<option value="">-- pilih --</option>';
    (j.scripts || []).forEach(function(s) {
      rows += '<tr><td>' + esc(s.name) + '</td><td>' + (s.size/1024).toFixed(1) + ' KB</td><td class="hide-mobile">' + fmtTime(s.created) + '</td>'
        + '<td><div class="actions">'
        + '<button class="mini ghost" onclick="editScript(&quot;' + esc(s.id) + '&quot;)">Edit</button>'
        + '<button class="mini ghost" onclick="loaderFor(&quot;' + esc(s.id) + '&quot;)">Loader</button>'
        + '<button class="mini danger" onclick="delScript(&quot;' + esc(s.id) + '&quot;)">Hapus</button>'
        + '</div></td></tr>';
      sel += '<option value="' + esc(s.id) + '">' + esc(s.name) + '</option>';
    });
    tb.innerHTML = rows;
    document.getElementById('scEmpty').classList.toggle('hidden', (j.scripts||[]).length > 0);
    document.getElementById('kScript').innerHTML = sel;
  });
}
function saveScript() {
  var name = document.getElementById('scName').value.trim();
  var content = document.getElementById('scContent').value;
  if (!name || !content) return toast('Nama dan isi script wajib diisi', false);
  api('/admin/scripts','POST',{ id: document.getElementById('scId').value || undefined, name: name, content: content })
    .then(function(j) {
      if (!j.ok) return toast(j.message || j.error, false);
      toast('Script tersimpan'); clearScForm(); loadScripts();
    });
}
function editScript(id) {
  api('/admin/scripts/get?id=' + encodeURIComponent(id)).then(function(j) {
    if (!j.ok) return;
    document.getElementById('scId').value = j.script.id;
    document.getElementById('scName').value = j.script.name;
    document.getElementById('scContent').value = j.script.content;
    showTab('scripts');
    window.scrollTo(0, 0);
  });
}
function delScript(id) {
  if (!confirm('Hapus script ini? Key yang terhubung jadi tidak bisa dipakai.')) return;
  api('/admin/scripts/delete','POST',{id:id}).then(function(j) {
    if (j.ok) { toast('Script dihapus'); loadScripts(); }
  });
}
function clearScForm() {
  document.getElementById('scId').value = '';
  document.getElementById('scName').value = '';
  document.getElementById('scContent').value = '';
}
function loaderFor(id) {
  var url = location.origin + '/api/loader?key=ISI_KEY_DISINI';
  copy(url);
  toast('Link loader tersalin. Ganti ISI_KEY_DISINI dengan key asli (atau pakai tombol Loader di tab Keys).');
}

// ---------- keys ----------
function genKeys() {
  var scriptId = document.getElementById('kScript').value;
  if (!scriptId) return toast('Pilih script dulu', false);
  api('/admin/keys','POST',{
    script_id: scriptId,
    days: parseInt(document.getElementById('kDays').value || '30'),
    count: parseInt(document.getElementById('kCount').value || '1'),
    max_resets: parseInt(document.getElementById('kResets').value || '2'),
  }).then(function(j) {
    if (!j.ok) return toast(j.message || j.error, false);
    var box = document.getElementById('genResult');
    box.classList.remove('hidden');
    box.textContent = j.keys.join('\\n');
    box.onclick = function(){ copy(j.keys.join('\\n')); };
    toast(j.keys.length + ' key berhasil dibuat');
    loadKeys(); loadStats();
  });
}
function loadKeys() {
  api('/admin/keys').then(function(j) {
    if (!j.ok) return;
    keysCache = j.keys || [];
    renderKeys();
  });
}
function renderKeys() {
  var q = (document.getElementById('kSearch').value || '').toLowerCase();
  var tb = document.querySelector('#kTable tbody');
  var rows = '', shown = 0;
  var nowTs = Math.floor(Date.now()/1000);
  keysCache.forEach(function(k) {
    if (q && (k.key + ' ' + (k.script_name||'') + ' ' + (k.hwid||'')).toLowerCase().indexOf(q) < 0) return;
    shown++;
    var badge = k.state === 'active' ? '<span class="badge b-ok">ACTIVE</span>'
      : k.state === 'banned' ? '<span class="badge b-bad">BANNED</span>'
      : '<span class="badge b-mut">EXPIRED</span>';
    var loaderUrl = location.origin + '/api/loader?key=' + k.key;
    rows += '<tr><td class="mono">' + esc(k.key) + '</td><td>' + esc(k.script_name||k.script_id) + '</td><td>' + badge + '</td>'
      + '<td class="hide-mobile mono small">' + (k.hwid ? esc(String(k.hwid).slice(0,14)) + '...' : '<span class="badge b-warn">UNBOUND</span>') + '</td>'
      + '<td class="hide-mobile">' + k.resets_left + '</td>'
      + '<td>' + (k.state === 'expired' ? '-' : fmtDur(k.expires_at - nowTs)) + '</td>'
      + '<td class="hide-mobile small">' + (k.last_used ? fmtTime(k.last_used) : 'belum') + '</td>'
      + '<td><div class="actions">'
      + '<button class="mini ghost" title="Copy link loader" onclick="copy(&quot;' + loaderUrl + '&quot;)">Loader</button>'
      + (k.state === 'banned'
          ? '<button class="mini okbtn" onclick="keyAction(&quot;' + k.key + '&quot;,&quot;unban&quot;)">Unban</button>'
          : '<button class="mini danger" onclick="keyAction(&quot;' + k.key + '&quot;,&quot;ban&quot;)">Ban</button>')
      + '<button class="mini ghost" title="Reset HWID" onclick="keyAction(&quot;' + k.key + '&quot;,&quot;reset&quot;)">Reset</button>'
      + '<button class="mini ghost" title="Perpanjang" onclick="keyAction(&quot;' + k.key + '&quot;,&quot;extend&quot;)">+30h</button>'
      + '<button class="mini danger" onclick="delKey(&quot;' + k.key + '&quot;)">Hapus</button>'
      + '</div></td></tr>';
  });
  tb.innerHTML = rows;
  document.getElementById('kEmpty').classList.toggle('hidden', shown > 0);
}
function keyAction(key, action) {
  api('/admin/keys/action','POST',{key:key, action:action, days:30}).then(function(j) {
    if (!j.ok) return toast(j.message || j.error, false);
    toast('OK: ' + action); loadKeys(); loadStats();
  });
}
function delKey(key) {
  if (!confirm('Hapus key ini permanen?')) return;
  api('/admin/keys/action','POST',{key:key, action:'delete'}).then(function(j) {
    if (j.ok) { toast('Key dihapus'); loadKeys(); loadStats(); }
  });
}

init();
</script>
</body>
</html>`;

function panelHtml() {
  return new Response(PANEL_HTML, {
    headers: { 'Content-Type': 'text/html; charset=utf-8', ...CORS },
  });
}

// ---------------------------------------------------------------------------
// Router utama
// ---------------------------------------------------------------------------
async function handle(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === 'OPTIONS')
    return new Response(null, { status: 204, headers: CORS });

  try {
    if (path === '/' || path === '/admin' || path === '/admin.html')
      return panelHtml();

    if (path === '/api/ping')
      return json({ ok: true, service: 'ScriptGuard', version: '1.0', time: now() });

    if (path === '/api/loader')
      return loaderEndpoint(url);

    if (path.startsWith('/api/')) {
      const ip = request.headers.get('CF-Connecting-IP') || '0.0.0.0';
      if (await rateLimited(env, ip, 'api', 60))
        return json({ ok: false, error: 'RATE_LIMITED', message: 'Terlalu banyak request' }, 429);
      const body = request.method === 'POST' ? (await readJson(request)) || {} : {};

      if (path === '/api/execute') {
        if (await rateLimited(env, ip, 'exec', 15))
          return json({ ok: false, error: 'RATE_LIMITED', message: 'Terlalu banyak eksekusi, tunggu sebentar' }, 429);
        return executeScript(env, body, ip);
      }
      if (path === '/api/validate') return validateKey(env, body);
      if (path === '/api/heartbeat') return heartbeat(env, body, ip);
      return json({ ok: false, error: 'NOT_FOUND' }, 404);
    }

    if (path.startsWith('/admin/')) {
      const ip = request.headers.get('CF-Connecting-IP') || '0.0.0.0';
      return adminRoute(request, env, path, ip);
    }

    return json({ ok: false, error: 'NOT_FOUND' }, 404);
  } catch (e) {
    return json({ ok: false, error: 'SERVER_ERROR', message: String((e && e.message) || e) }, 500);
  }
}

export default { fetch: handle };
