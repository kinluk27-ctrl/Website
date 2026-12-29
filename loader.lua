local KEY = "ISI_KEY_KAMU_DISINI"
local ENDPOINT = "ISI_URL_WORKER_KAMU"

local PREFIX = "[ScriptGuard] "

local HttpService = game:GetService("HttpService")
local Players = game:GetService("Players")

if getgenv then
  local genv = getgenv()
  if genv.__SGU_LOADED then
    print(PREFIX .. "Loader sudah dijalankan di sesi ini.")
    return
  end
  genv.__SGU_LOADED = true
end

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

local hwid = getHWID()

local resp = apiCall("/api/execute", { key = KEY, hwid = hwid })
if not resp.ok then
  error(PREFIX .. "Gagal: " .. tostring(resp.message or resp.error or "UNKNOWN"), 0)
end

if os.time() > (resp.e or 0) + 5 then
  error(PREFIX .. "Payload kedaluwarsa (TTL). Jalankan ulang loader.", 0)
end

local plain = decryptPayload(resp.d, KEY, resp.n)
if strHash(plain) ~= resp.c then
  error(PREFIX .. "Integritas payload gagal (checksum). Jalankan ulang loader.", 0)
end

task.spawn(function()
  while true do
    task.wait(30)
    pcall(function()
      apiCall("/api/heartbeat", { key = KEY, hwid = hwid })
    end)
  end
end)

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
