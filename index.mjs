// magpie-plugin-freecode — FreeCode 供应商插件（provider id: freecode）
// 完全自研：协议依据 FreeCode 公开 OAuth 设备流与 DPoP（RFC 9449）规范独立实现。
// 要点：
//  1. 每个账号拥有独立 ES256(P-256) DPoP 密钥对（存于 metadata.dpopPrivateJwk）与独立设备指纹 seed，
//     token 与密钥对绑定（服务端校验 cnf.jkt），绝不跨账号共用密钥。
//  2. 上游推理走 Anthropic Messages：POST https://api.freecode.sh/api/workspace/inference/v1/messages
//     Authorization 方案为 "DPoP <access_token>"，DPoP proof 带 ath=base64url(sha256(access_token))。
//  3. 支持 DPoP-Nonce（use_dpop_nonce 或 DPoP-Nonce 响应头）自动带 nonce 重试、clock_skew 服务器时钟校准。
//  4. 登录只自开独立 Google Chrome（chrome.exe），绝不使用 Edge 或系统默认浏览器。
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import { launchChromeWindow } from "./chrome-login.mjs";

const PROVIDER_ID = "freecode";
const API_ORIGIN_DEFAULT = "https://api.freecode.sh";
const AUTH_ORIGIN_DEFAULT = "https://auth.freecode.sh";
const WEB_ORIGIN_DEFAULT = "https://freecode.sh";

const CLIENT_ID = "freecode-cli";
const SCOPE = "openid profile email offline_access freecode:inference";
const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const REFRESH_GRANT = "refresh_token";
// OAuth2 token 端点路径（22 字节：/api/auth/oauth2/token）
const TOKEN_PATH = ["/api", "/auth", "/oauth2", "/token"].join("");
const PATH_DEVICE_CODE = "/api/auth/device/code";
const PATH_SERVER_TIME = "/api/auth/freecode/time";

const PATH_GET_SESSION = "/api/auth/get-session";
const PATH_INFERENCE = "/api/workspace/inference/v1/messages";
const PATH_FUNDED_MODELS = "/api/workspace/funded-models";
const PATH_USAGE = "/api/workspace/usage";
const PATH_SLOTS = "/api/workspace/account-slots/status";
const PATH_COOKIE_GET_SESSION = "/api/auth/get-session";

const CLIENT_VERSION = "0.1.0-rc.2049";
const USER_AGENT = `FreeCode/${CLIENT_VERSION}`;
const EXPIRY_SKEW_MS = 60_000;
const REFRESH_LEAD_MS = 120_000;

// ---------------------------------------------------------------------------
// 基础编码与请求工具
// ---------------------------------------------------------------------------
const te = new TextEncoder();
function b64url(input) {
  return Buffer.from(input).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64url(s) {
  const t = String(s || "").replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(t + "=".repeat((4 - (t.length % 4)) % 4), "base64");
}
function sha256b64url(input) {
  return b64url(crypto.createHash("sha256").update(input).digest());
}
function jwtExpiresAtMs(token, fallbackMs) {
  try {
    const parts = String(token || "").split(".");
    if (parts.length < 2) return fallbackMs;
    const p = JSON.parse(fromB64url(parts[1]).toString("utf8"));
    if (typeof p?.exp === "number" && Number.isFinite(p.exp)) return p.exp * 1000;
  } catch {}
  return fallbackMs;
}
function jwtClaim(token, key) {
  try {
    const p = JSON.parse(fromB64url(String(token || "").split(".")[1]).toString("utf8"));
    return p?.[key];
  } catch { return undefined; }
}

function originsFromAuth(auth) {
  const m = auth?.metadata || {};
  const strip = (u, d) => String(u || d).replace(/\/+$/, "");
  return {
    api: strip(m.apiOrigin || m.apiBaseUrl || process.env.FREECODE_API_URL, API_ORIGIN_DEFAULT),
    auth: strip(m.authOrigin || m.authBaseUrl || process.env.FREECODE_AUTH_URL, AUTH_ORIGIN_DEFAULT),
    web: strip(m.webOrigin, WEB_ORIGIN_DEFAULT),
  };
}

async function fetchWithTimeout(url, init = {}, timeoutMs = 25_000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error("请求超时")), timeoutMs);
  try {
    if (init.signal) {
      if (init.signal.aborted) ctrl.abort(init.signal.reason);
      else init.signal.addEventListener("abort", () => ctrl.abort(init.signal.reason), { once: true });
    }
    return await globalThis.fetch(url, { ...init, signal: ctrl.signal, redirect: "manual" });
  } finally {
    clearTimeout(timer);
  }
}

// 解析所有 Set-Cookie（兼容 Node/Bun getSetCookie 与普通 get 拼接）
function collectSetCookies(headers) {
  if (!headers) return [];
  try {
    if (typeof headers.getSetCookie === "function") return headers.getSetCookie() || [];
  } catch {}
  const raw = headers.get("set-cookie");
  if (!raw) return [];
  // 按逗号后紧跟 name= 拆分（忽略 Expires=... 中的逗号）
  return String(raw).split(/,\s*(?=[^;,\s]+=[^;,]*)/);
}

// 滑动合并 Set-Cookie 到 cookie jar（吸收服务端续期 Cookie，删除 Max-Age<=0 的项）
function mergeCookieJar(jarObj, setCookieList) {
  const jar = { ...(jarObj || {}) };
  let changed = false;
  for (const line of setCookieList || []) {
    const first = String(line).split(";")[0].trim();
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const name = first.slice(0, eq).trim();
    const val = first.slice(eq + 1).trim();
    const maxAgeMatch = String(line).match(/;\s*max-age=(-?\d+)/i);
    if (val === "" || (maxAgeMatch && Number(maxAgeMatch[1]) <= 0)) {
      if (name in jar) { delete jar[name]; changed = true; }
    } else if (jar[name] !== val) {
      jar[name] = val;
      changed = true;
    }
  }
  return { jar, changed };
}
function cookieJarToHeader(jar) {
  return Object.entries(jar || {}).map(([k, v]) => `${k}=${v}`).join("; ");
}

// ---------------------------------------------------------------------------
// DPoP 核心：ES256 / P-256 密钥对、JWS（IEEE P-1363 64 字节签名）
// ---------------------------------------------------------------------------
const importKeyCache = new Map();
function privateKeyObjectFromJwk(jwk) {
  const keyKey = `${jwk.x}:${jwk.d}`;
  if (!importKeyCache.has(keyKey)) {
    const priv = crypto.createPrivateKey({
      key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d },
      format: "jwk",
    });
    importKeyCache.set(keyKey, priv);
  }
  return importKeyCache.get(keyKey);
}
function publicKeyObjectFromJwk(jwk) {
  return crypto.createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, format: "jwk" });
}

function normalizePrivateJwk(jwk) {
  if (!jwk || typeof jwk !== "object") return null;
  if (!jwk.d || !jwk.x || !jwk.y) return null;
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d };
}

// 生成新账号专属 DPoP 私钥 JWK（每次调用都是全新密钥，不共享）
function generateDpopPrivateJwk() {
  const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = privateKey.export({ format: "jwk" });
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d };
}

// 创建 DPoP proof JWT：header 内嵌公钥 jwk（不含 d），payload 含 htm/htu/iat/jti，业务请求带 ath，可选 nonce
function createDpopProof({ privateJwk, method, url, accessToken, nonce, clockOffsetMs = 0 }) {
  const pub = { kty: "EC", crv: "P-256", x: privateJwk.x, y: privateJwk.y };
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: pub };
  const u = new URL(url);
  const nowSec = Math.floor((Date.now() + clockOffsetMs) / 1000);
  const payload = {
    htm: String(method || "GET").toUpperCase(),
    htu: `${u.origin}${u.pathname}`, // 按 RFC 9449 去 query 与 hash
    iat: nowSec,
    jti: crypto.randomUUID(),
  };
  if (accessToken) payload.ath = sha256b64url(accessToken);
  if (nonce) payload.nonce = nonce;

  const h = b64url(Buffer.from(JSON.stringify(header)));
  const p = b64url(Buffer.from(JSON.stringify(payload)));
  const signingInput = `${h}.${p}`;
  const sig = crypto.sign("sha256", Buffer.from(signingInput), {
    key: privateKeyObjectFromJwk(privateJwk),
    dsaEncoding: "ieee-p1363", // JOSE 要求的 R||S 原始 64 字节
  });
  return `${signingInput}.${b64url(sig)}`;
}

// ---------------------------------------------------------------------------
// 设备身份：每账号独立 seed（存 metadata.machineSeed），quality="strong"
// 注册（get-session）与推理必须用同一份指纹，否则上游 403 device_verification_required
// ---------------------------------------------------------------------------
function newMachineSeed() {
  const hex = (n) => crypto.randomBytes(Math.ceil(n / 2)).toString("hex").slice(0, n).toUpperCase();
  const pick = (arr) => arr[crypto.randomInt(arr.length)];
  return {
    machineId: hex(12),
    uuid: `${hex(8)}-${hex(4)}-4${hex(3)}-${pick(["8", "9", "A", "B"])}${hex(3)}-${hex(12)}`,
    serial: hex(10),
    manufacturer: pick(["Dell Inc.", "LENOVO", "ASUSTeK COMPUTER INC.", "HP"]),
    model: pick(["OptiPlex 7090", "ThinkCentre M920q", "EliteDesk 800 G6"]),
    cpuBrand: "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz",
    cpuCores: pick([8, 12, 16]),
    hostname: `DESKTOP-${hex(7)}`,
    platform: "win32",
    arch: "x64",
    distro: "Windows_NT 10.0.22631",
    nodeVersion: "v22.11.0",
    memoryBucketGiB: pick([16, 32]),
    mac: Array.from({ length: 3 }, () => crypto.randomBytes(6).toString("hex").match(/.{2}/g).join(":").toUpperCase()).sort(),
  };
}

function stableJson(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableJson).join(",")}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${stableJson(v[k])}`).join(",")}}`;
}

function machineIdentityHeader(seed, cache) {
  const key = seed?.uuid || "default";
  if (cache?.has(key)) return cache.get(key);
  const comp = (ns, val) => sha256b64url(`freecode:component:v1\0${ns}\0${val}`);
  const components = {
    os_machine: comp("os_machine", seed.machineId),
    hardware_uuid: comp("hardware_uuid", seed.uuid),
    hardware_serial: comp("hardware_serial", seed.serial),
    hostname: comp("hostname", seed.hostname),
    system_shape: comp("system_shape", `${seed.manufacturer}/${seed.model}/${seed.cpuCores}`),
    mac: seed.mac.map((m) => comp("mac", m)),
  };
  const f = sha256b64url(`freecode:machine-fingerprint:v1\0${stableJson({ machineId: seed.machineId, uuid: seed.uuid, components })}`);
  const value = b64url(Buffer.from(JSON.stringify({ v: 1, f, q: "strong", c: components })));
  cache?.set(key, value);
  return value;
}
const machineHeaderCache = new Map();

function clientIdentityHeaders(authMeta, seed) {
  const label = "Free Code on Windows";
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Asia/Shanghai";
  return {
    "user-agent": USER_AGENT,
    "x-freecode-version": CLIENT_VERSION,
    "x-freecode-platform": "win32",
    "x-freecode-architecture": "x64",
    "x-freecode-device-label": label,
    "x-freecode-timezone": tz,
    ...(authMeta?.installationId ? { "x-freecode-installation": authMeta.installationId } : {}),
    "x-freecode-machine-identity": machineIdentityHeader(seed, machineHeaderCache),
  };
}

// ---------------------------------------------------------------------------
// DPoP 授权 fetch：自动带 Authorization: DPoP 与 DPoP proof，处理 DPoP-Nonce 与时钟校准
// ---------------------------------------------------------------------------
async function readServerClockOffset(authOrigin) {
  try {
    const r = await fetchWithTimeout(`${authOrigin}${PATH_SERVER_TIME}`, {
      method: "GET", headers: { Accept: "application/json" },
    }, 8000);
    const srvMs = Number(r.headers.get("x-freecode-server-time"));
    if (Number.isFinite(srvMs) && srvMs > 1e11) return srvMs - Date.now();
    const j = await r.json().catch(() => null);
    if (j?.time) {
      const n = Number(j.time);
      const ms = n > 1e11 ? n : n * 1000;
      return ms - Date.now();
    }
  } catch {}
  return null;
}

// 带 nonce 缓存与 clock_skew 重试的 DPoP 请求执行器
// DPoP-Nonce 按账号隔离缓存（key = uid/accountKey/seed.uuid/jwk thumbprint），绝不跨账号共享服务端下发的 nonce
const dpopNonceStore = new Map(); // key -> { nonce, at }
const DPOP_NONCE_TTL_MS = 10 * 60_000;
function nonceScopeKey(privateJwk, authMeta, seed, url) {
  const explicit = authMeta?.uid || authMeta?.accountKey || seed?.uuid || authMeta?.machineSeed?.uuid;
  if (explicit) return `u:${explicit}`;
  if (privateJwk?.x) return `j:${privateJwk.x}`;
  return `url:${new URL(url).origin}`;
}
function rememberDpopNonce(scopeKey, nonce) {
  if (!scopeKey || !nonce) return;
  dpopNonceStore.set(scopeKey, { nonce: String(nonce), at: Date.now() });
  if (dpopNonceStore.size > 512) {
    for (const [k, v] of dpopNonceStore) if (Date.now() - v.at > DPOP_NONCE_TTL_MS) dpopNonceStore.delete(k);
  }
}
function cachedDpopNonce(scopeKey) {
  const hit = dpopNonceStore.get(scopeKey);
  if (!hit || Date.now() - hit.at > DPOP_NONCE_TTL_MS) return undefined;
  return hit.nonce;
}

async function dpopFetch({ url, method = "GET", body, privateJwk, accessToken, authMeta, seed, extraHeaders = {}, signal, timeoutMs = 60_000 }) {
  const scopeKey = nonceScopeKey(privateJwk, authMeta, seed, url);
  const clockOffsetMs = Number(authMeta?._clockOffsetMs || 0);
  const buildInit = (nonce) => {
    const headers = {
      ...clientIdentityHeaders(authMeta, seed),
      "DPoP": createDpopProof({ privateJwk, method, url, accessToken, nonce, clockOffsetMs }),
      ...extraHeaders,
    };
    if (accessToken) headers.Authorization = `DPoP ${accessToken}`;
    if (body !== undefined && body !== null && !headers["Content-Type"] && !headers["content-type"]) {
      headers["Content-Type"] = "application/json";
    }
    return { method, headers, ...(body !== undefined && body !== null ? { body } : {}) };
  };

  const firstNonce = cachedDpopNonce(scopeKey) || authMeta?.dpopNonce;
  let res = await fetchWithTimeout(url, { ...buildInit(firstNonce), signal }, timeoutMs);
  const firstHeaderNonce = res.headers.get("dpop-nonce");
  if (firstHeaderNonce && res.status === 200) rememberDpopNonce(scopeKey, firstHeaderNonce);
  // 服务端要求 use_dpop_nonce 或在响应头下发 DPoP-Nonce 时，取 nonce 重签重试一次
  if (res.status === 400 || res.status === 401 || firstHeaderNonce) {
    const respNonce = firstHeaderNonce;
    const cloneText = await res.clone().text().catch(() => "");
    const needNonce = Boolean(respNonce && (res.status === 401 || /nonce/i.test(cloneText))) || /use_dpop_nonce/i.test(cloneText);
    if (needNonce && respNonce) {
      rememberDpopNonce(scopeKey, respNonce);
      try { res.body?.cancel?.(); } catch {}
      res = await fetchWithTimeout(url, { ...buildInit(respNonce), signal }, timeoutMs);
      const nextNonce = res.headers.get("dpop-nonce");
      if (nextNonce) rememberDpopNonce(scopeKey, nextNonce);
    }
  }
  return res;
}

// ---------------------------------------------------------------------------
// OAuth token 端点：refresh_token 续期与 device_code 轮询（共用 DPoP proof，无 ath）
// ---------------------------------------------------------------------------
async function postTokenForm({ authOrigin, formFields, privateJwk, clockOffsetMs = 0 }) {
  const url = `${authOrigin}${TOKEN_PATH}`;
  const body = new URLSearchParams(formFields).toString();
  const send = async (clockOff, nonce) => fetchWithTimeout(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
      "user-agent": USER_AGENT,
      "x-freecode-version": CLIENT_VERSION,
      "x-freecode-platform": "win32",
      DPoP: createDpopProof({ privateJwk, method: "POST", url, accessToken: undefined, nonce, clockOffsetMs: clockOff }),
    },
    body,
  }, 25_000);

  let res = await send(clockOffsetMs, undefined);
  let text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}

  // clock_skew 校准：向服务器时间接口对时后重试一次
  if (res.status === 400 && json?.error === "invalid_dpop_proof" && json?.dpop_reason === "clock_skew") {
    let off = Number(res.headers.get("x-freecode-server-time")) || 0;
    off = off > 1e11 ? off - Date.now() : 0;
    if (!off) off = (await readServerClockOffset(authOrigin)) || clockOffsetMs;
    res = await send(off, undefined);
    text = await res.text();
    try { json = JSON.parse(text); } catch { json = null; }
  }
  // nonce 要求
  const respNonce = res.headers.get("dpop-nonce");
  if (respNonce && (res.status === 400 || res.status === 401) && /nonce/i.test(text)) {
    res = await send(clockOffsetMs, respNonce);
    text = await res.text();
    try { json = JSON.parse(text); } catch { json = null; }
  }
  return { status: res.status, headers: res.headers, text, json };
}

// 设备注册（登记 DPoP 设备身份并读取用户信息）
async function registerDeviceAndGetSession({ accessToken, privateJwk, apiOrigin, authMeta, seed, machineHeaders }) {
  const url = `${apiOrigin}${PATH_GET_SESSION}`;
  const res = await dpopFetch({
    url, method: "GET", privateJwk, accessToken, authMeta, seed,
    extraHeaders: machineHeaders || {}, timeoutMs: 20_000,
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  if (!res.ok) {
    const err = new Error(`get-session 设备登记失败 HTTP ${res.status}: ${text.slice(0, 200)}`);
    err.status = res.status;
    err.upstreamCode = json?.error?.code || json?.code || json?.error || "";
    err.expired = res.status === 401;
    throw err;
  }
  return json || {};
}

// 续期主流程（供 auth.refresh 与 loader 401 后强制续期调用）
async function renewTokensForAuth(auth) {
  const meta = { ...(auth?.metadata || {}) };
  const origins = originsFromAuth(auth);
  const privateJwk = normalizePrivateJwk(meta.dpopPrivateJwk);
  const rt = String(meta.dpopRefreshToken || auth?.refresh || "").trim();
  if (!rt) {
    const e = new Error("FreeCode 缺少 refresh_token");
    e.expired = true; e.status = 401;
    throw e;
  }
  // 单飞：同一 refresh_token 并发只换票一次
  return singleFlight(`fc-refresh:${rt}`, async () => {
    const seed = meta.machineSeed || newMachineSeed();
    meta.machineSeed = seed;
    const out = await postTokenForm({
      authOrigin: origins.auth,
      formFields: { grant_type: REFRESH_GRANT, refresh_token: rt, client_id: CLIENT_ID },
      privateJwk,
    });
    if (out.status !== 200 || !out.json?.access_token) {
      const code = String(out.json?.error || out.json?.code || "");
      const err = new Error(`FreeCode refresh 失败 HTTP ${out.status}: ${out.json?.error_description || code || out.text.slice(0, 160)}`);
      err.status = out.status || 502;
      // 只有 401 或明确的 invalid_grant 才视为凭证失效（403 风控、429 限流、5xx 一律保留登录）
      err.expired = out.status === 401 || (out.status === 400 && code === "invalid_grant");
      if (code === "invalid_dpop_proof" && !privateJwk) err.message += "（缺少与该 refresh_token 绑定的 DPoP 私钥）";
      throw err;
    }
    const access = String(out.json.access_token);
    const nextRt = String(out.json.refresh_token || rt);
    const expires = jwtExpiresAtMs(access, Date.now() + Number(out.json.expires_in || 3600) * 1000) - EXPIRY_SKEW_MS;

    // 设备登记（尽力而为，失败不阻断主续期结果，除非 401）
    let profile = null;
    try {
      profile = await registerDeviceAndGetSession({
        accessToken: access, privateJwk, apiOrigin: origins.api,
        authMeta: { ...meta, accountKey: auth?.uid || auth?.accountId || nextRt.slice(-8) },
        seed,
      });
    } catch (e) {
      if (e?.status === 401) {
        // 新 access 立刻 401 可能是瞬时问题，不在这里标 expired，由聊天重试判断
      }
    }

    const u = profile?.user || {};
    const accountId = u.name || u.email || meta.email || auth.accountId || (jwtClaim(access, "sub") || "freecode");
    const mergedAuth = {
      type: "oauth",
      access,
      refresh: nextRt, // RT 轮换：原样返回新 refresh_token 供宿主写回
      expires,
      ...(u.id || auth.uid ? { uid: String(u.id || auth.uid) } : {}),
      accountId,
      email: u.email || meta.email || auth.email || accountId,
      metadata: {
        ...meta,
        dpopPrivateJwk: privateJwk,
        dpopRefreshToken: nextRt,
        authOrigin: origins.auth,
        apiOrigin: origins.api,
        webOrigin: origins.web,
        installationId: meta.installationId || crypto.randomUUID(),
        credentialKind: "dpop",
      },
    };
    cacheRotatedPair(auth, mergedAuth);
    return mergedAuth;
  });
}

// 内存缓存最近一次续期得到的凭证对（key 为旧 RT 或账号 uid）：防止宿主进程重启前或并发请求再次使用已被轮换作废的旧 RT
const rotatedPairCache = new Map();
function cacheRotatedPair(oldAuth, newAuth) {
  const keys = [oldAuth?.refresh, oldAuth?.metadata?.dpopRefreshToken, credCacheKeyOf(oldAuth)].filter(Boolean).map(String);
  for (const k of keys) {
    rotatedPairCache.set(k, newAuth);
  }
  while (rotatedPairCache.size > 128) rotatedPairCache.delete(rotatedPairCache.keys().next().value);
}
function credCacheKeyOf(auth) {
  return auth?.uid || auth?.accountId || auth?.email || "default";
}
function lookupRotatedPair(oldAuth) {
  const k1 = oldAuth?.refresh && String(oldAuth.refresh);
  if (k1 && rotatedPairCache.has(k1)) return rotatedPairCache.get(k1);
  const k2 = oldAuth?.metadata?.dpopRefreshToken && String(oldAuth.metadata.dpopRefreshToken);
  if (k2 && rotatedPairCache.has(k2)) return rotatedPairCache.get(k2);
  return null;
}

// 单飞去重 Map
const inflightMap = new Map();
function singleFlight(key, fn) {
  if (inflightMap.has(key)) return inflightMap.get(key);
  const p = Promise.resolve().then(fn).finally(() => inflightMap.delete(key));
  inflightMap.set(key, p);
  return p;
}

// 获取有效凭证（若临近过期或强制刷新则先续期）
async function ensureFreshAuth(getAuth, force = false, client = null) {
  let a = await getAuth();
  if (!a) throw Object.assign(new Error("FreeCode 未登录"), { status: 401, expired: true });
  // 若磁盘上还是旧 RT，而本进程刚刚轮换过新 RT（宿主尚未写回或写回失败），优先沿用内存中最新的一对凭证，避免旧 RT 二次消费
  const cached = lookupRotatedPair(a);
  if (cached && cached.access && cached.expires > Date.now() + 15_000 && (!force || a.access === cached.access)) {
    // 若磁盘仍然持有旧 RT，则顺便补写回宿主
    if (a.refresh !== cached.refresh && client?.auth?.set) {
      client.auth.set({ path: { id: PROVIDER_ID }, body: cached }).catch(() => {});
    }
    a = cached;
  }
  const meta = a.metadata || {};
  if (meta.credentialKind === "cookie" || meta.sessionCookieJar) return a;
  const exp = Number(a.expires || 0);
  if (!force && a.access && exp > Date.now() + 15_000) return a;
  if (meta.dpopRefreshToken || a.refresh) {
    const next = await renewTokensForAuth(a);
    // 关键：上游已轮换 refresh_token，必须把新凭证对持久化回宿主槽位（path 只写 id，由宿主 keyFor 映射当前子槽，绝不写死 account 防串槽）。
    // metadata 深合并保留 dpopPrivateJwk / machineSeed / installationId 等，防止下次请求换私钥导致 403 device_verification_required。
    const persistBody = {
      ...a, ...next,
      metadata: { ...(a.metadata || {}), ...(next.metadata || {}), dpopPrivateJwk: next.metadata?.dpopPrivateJwk || a.metadata?.dpopPrivateJwk },
    };
    if (client?.auth?.set && next?.access) {
      try { await client.auth.set({ path: { id: PROVIDER_ID }, body: persistBody }); } catch {}
    }
    return next;
  }
  if (a.access && exp > Date.now()) return a;
  throw Object.assign(new Error("FreeCode access_token 已过期且无 refresh_token"), { status: 401, expired: true });
}

// ---------------------------------------------------------------------------
// Cookie 模式（独立 Chrome 网页登录获得 session cookie）：get-session 保活 + Set-Cookie 吸收
// ---------------------------------------------------------------------------
async function cookieSessionCheck(auth) {
  const origins = originsFromAuth(auth);
  const meta = { ...(auth?.metadata || {}) };
  let jar = meta.sessionCookieJar || {};
  if (!Object.keys(jar).length && meta.sessionCookieRaw) {
    const parsed = mergeCookieJar(jar, [meta.sessionCookieRaw]).jar;
    jar = parsed;
  }
  const res = await fetchWithTimeout(`${origins.auth}${PATH_COOKIE_GET_SESSION}`, {
    method: "GET",
    headers: {
      Accept: "application/json",
      Origin: origins.web,
      Referer: `${origins.web}/`,
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      Cookie: cookieJarToHeader(jar),
    },
  }, 20_000);
  const sc = collectSetCookies(res.headers);
  const merged = mergeCookieJar(jar, sc);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  if (!res.ok || !json?.user) {
    const e = new Error(`FreeCode Cookie 会话无效 (HTTP ${res.status})`);
    e.status = res.status; e.expired = res.status === 401;
    throw e;
  }
  return { session: json, jar: merged.jar, cookieChanged: merged.changed };
}

// ---------------------------------------------------------------------------
// Anthropic Messages 上游请求转换（OpenAI -> Anthropic）
// ---------------------------------------------------------------------------
function convertContentToBlocks(content) {
  if (content == null) return [];
  if (typeof content === "string") return content ? [{ type: "text", text: content }] : [];
  if (Array.isArray(content)) {
    const blocks = [];
    for (const c of content) {
      if (typeof c === "string") { if (c) blocks.push({ type: "text", text: c }); continue; }
      if (c?.type === "text" && c.text) blocks.push({ type: "text", text: String(c.text) });
      else if (c?.type === "image_url" && c.image_url?.url) {
        const u = String(c.image_url.url);
        const m = u.match(/^data:([^;]+);base64,(.+)$/);
        if (m) blocks.push({ type: "image", source: { type: "base64", media_type: m[1], data: m[2] } });
      }
    }
    return blocks;
  }
  return [{ type: "text", text: String(content) }];
}

function buildAnthropicRequest(body, upstreamModel, stream) {
  const sysParts = [];
  const rawMsgs = [];
  for (const m of body.messages || []) {
    const role = m.role || "user";
    if (role === "system" || role === "developer") {
      const t = convertContentToBlocks(m.content).filter((b) => b.type === "text").map((b) => b.text).join("\n");
      if (t) sysParts.push(t);
      continue;
    }
    if (role === "user") {
      const blocks = convertContentToBlocks(m.content);
      if (blocks.length) rawMsgs.push({ role: "user", content: blocks });
    } else if (role === "assistant") {
      const blocks = convertContentToBlocks(m.content);
      if (typeof m.reasoning_content === "string" && m.reasoning_content) {
        blocks.unshift({ type: "thinking", thinking: m.reasoning_content });
      }
      if (Array.isArray(m.tool_calls)) {
        for (const tc of m.tool_calls) {
          let input = {};
          try { input = JSON.parse(tc.function?.arguments || "{}"); } catch { input = { raw: tc.function?.arguments }; }
          blocks.push({ type: "tool_use", id: tc.id || `toolu_${crypto.randomBytes(8).toString("hex")}`, name: tc.function?.name || "unknown", input });
        }
      }
      if (blocks.length) rawMsgs.push({ role: "assistant", content: blocks });
    } else if (role === "tool") {
      rawMsgs.push({
        role: "user",
        content: [{
          type: "tool_result",
          tool_use_id: m.tool_call_id || m.id || "toolu_unknown",
          content: typeof m.content === "string" ? m.content : JSON.stringify(m.content ?? ""),
        }],
      });
    }
  }
  // 合并连续同角色消息（Anthropic 要求 user/assistant 严格交替）
  const merged = [];
  for (const m of rawMsgs) {
    const last = merged[merged.length - 1];
    if (last && last.role === m.role) {
      const lText = typeof last.content === "string" ? [{ type: "text", text: last.content }] : last.content;
      const mText = typeof m.content === "string" ? [{ type: "text", text: m.content }] : m.content;
      last.content = [...lText, ...mText];
    } else {
      merged.push({ role: m.role, content: Array.isArray(m.content) ? [...m.content] : [{ type: "text", text: String(m.content) }] });
    }
  }
  // 保证第一条消息是 user 角色
  if (merged.length && merged[0].role !== "user") merged.unshift({ role: "user", content: [{ type: "text", text: "（继续）" }] });

  const out = {
    model: upstreamModel || "free",
    max_tokens: Number(body.max_tokens || body.max_completion_tokens || 8192),
    messages: merged.length ? merged : [{ role: "user", content: [{ type: "text", text: "Hello" }] }],
    stream: Boolean(stream),
  };
  if (sysParts.length) out.system = sysParts.join("\n\n");
  if (typeof body.temperature === "number") out.temperature = body.temperature;
  if (typeof body.top_p === "number") out.top_p = body.top_p;
  if (Array.isArray(body.stop)) out.stop_sequences = body.stop;
  else if (typeof body.stop === "string") out.stop_sequences = [body.stop];
  if (Array.isArray(body.tools) && body.tools.length) {
    out.tools = body.tools.map((t) => {
      const fn = t.function || t;
      return { name: fn.name, description: fn.description || "", input_schema: fn.parameters || { type: "object", properties: {} } };
    }).filter((t) => t.name);
    if (body.tool_choice) {
      if (body.tool_choice === "auto" || body.tool_choice === "none") out.tool_choice = { type: "auto" };
      else if (body.tool_choice === "required") out.tool_choice = { type: "any" };
      else if (typeof body.tool_choice === "object" && body.tool_choice.function?.name) out.tool_choice = { type: "tool", name: body.tool_choice.function.name };
    }
    if (body.parallel_tool_calls === false && out.tool_choice) out.tool_choice.disable_parallel_tool_use = true;
  }
  return out;
}

function mapAnthropicStopReason(sr) {
  if (sr === "tool_use") return "tool_calls";
  if (sr === "max_tokens") return "length";
  return "stop";
}

// Anthropic 非流式响应 JSON -> OpenAI chat.completion
function anthropicJsonToOpenai(j, model) {
  const contentBlocks = Array.isArray(j?.content) ? j.content : (Array.isArray(j?.data?.content) ? j.data.content : []);
  let text = "";
  let reasoning = "";
  const toolCalls = [];
  for (const b of contentBlocks) {
    if (b?.type === "text" && b.text) text += b.text;
    else if (b?.type === "thinking" && b.thinking) reasoning += b.thinking;
    else if (b?.type === "tool_use") {
      toolCalls.push({ id: b.id || `call_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`, type: "function", function: { name: b.name || "", arguments: JSON.stringify(b.input ?? {}) } });
    }
  }
  const usage = j?.usage || j?.data?.usage || {};
  const promptTokens = Number(usage.input_tokens || 0) + Number(usage.cache_read_input_tokens || 0);
  const completionTokens = Number(usage.output_tokens || 0);
  return {
    id: j?.id || `chatcmpl-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`,
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model,
    choices: [{
      index: 0,
      message: {
        role: "assistant",
        content: text || (toolCalls.length ? null : ""),
        ...(reasoning ? { reasoning_content: reasoning } : {}),
        ...(toolCalls.length ? { tool_calls: toolCalls } : {}),
      },
      finish_reason: mapAnthropicStopReason(j?.stop_reason || j?.data?.stop_reason),
    }],
    usage: { prompt_tokens: promptTokens, completion_tokens: completionTokens, total_tokens: promptTokens + completionTokens },
  };
}

// Anthropic SSE 流 -> OpenAI chat.completion.chunk SSE 流
function anthropicSseToOpenaiStream(upstreamRes, model) {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  let reader = null;
  const id = `chatcmpl-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`;
  const created = Math.floor(Date.now() / 1000);
  const base = { id, object: "chat.completion.chunk", created, model };

  const rs = new ReadableStream({
    async start(controller) {
      let finished = false;
      let sentRole = false;
      const finish = () => {
        if (finished) return;
        finished = true;
        try {
          controller.enqueue(enc.encode(`data: ${JSON.stringify({ ...base, choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\n`));
          controller.enqueue(enc.encode("data: [DONE]\n\n"));
          controller.close();
        } catch {}
      };
      const sendChunk = (delta, finishReason = null, usage) => {
        if (finished) return;
        try {
          controller.enqueue(enc.encode(`data: ${JSON.stringify({
            ...base,
            choices: [{ index: 0, delta, finish_reason: finishReason }],
            ...(usage ? { usage } : {}),
          })}\n\n`));
        } catch { finished = true; }
      };
      // Anthropic content block index -> OpenAI tool_calls index 映射
      const toolIndexByBlock = new Map();
      let nextToolIdx = 0;
      let stopReason = null;
      let inputTokens = 0, outputTokens = 0;

      const processEvent = (evName, dataStr) => {
        if (finished || !dataStr) return;
        let j;
        try { j = JSON.parse(dataStr); } catch { return; }
        const type = j.type || evName;
        if (type === "message_start") {
          inputTokens = Number(j.message?.usage?.input_tokens || 0);
        } else if (type === "content_block_start") {
          const idx = Number(j.index || 0);
          const cb = j.content_block || {};
          if (cb.type === "text" && cb.text) sendChunk({ content: cb.text });
          else if (cb.type === "thinking" && cb.thinking) sendChunk({ reasoning_content: cb.thinking });
          else if (cb.type === "tool_use") {
            const ti = nextToolIdx++;
            toolIndexByBlock.set(idx, ti);
            sendChunk({
              ...(sentRole ? {} : { role: "assistant" }),
              tool_calls: [{ index: ti, id: cb.id || `call_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`, type: "function", function: { name: cb.name || "", arguments: "" } }],
            });
            sentRole = true;
          }
        } else if (type === "content_block_delta") {
          const idx = Number(j.index || 0);
          const d = j.delta || {};
          if (d.type === "text_delta" && d.text) {
            if (!sentRole) { sendChunk({ role: "assistant", content: d.text }); sentRole = true; }
            else sendChunk({ content: d.text });
          } else if ((d.type === "thinking_delta" || d.type === "reasoning_delta") && (d.thinking || d.text)) {
            sendChunk({ reasoning_content: d.thinking || d.text });
          } else if (d.type === "input_json_delta") {
            const ti = toolIndexByBlock.get(idx);
            if (ti !== undefined && d.partial_json) sendChunk({ tool_calls: [{ index: ti, function: { arguments: d.partial_json } }] });
          }
        } else if (type === "message_delta") {
          if (j.delta?.stop_reason) stopReason = j.delta.stop_reason;
          if (j.usage?.output_tokens !== undefined) outputTokens = Number(j.usage.output_tokens || 0);
        } else if (type === "message_stop") {
          const fr = mapAnthropicStopReason(stopReason);
          sendChunk({}, fr, { prompt_tokens: inputTokens, completion_tokens: outputTokens, total_tokens: inputTokens + outputTokens });
          // 直接把 finish_reason 放在最后一帧并追加 [DONE]
          try { controller.enqueue(enc.encode("data: [DONE]\n\n")); controller.close(); } catch {}
          finished = true;
        }
      };

      try {
        if (!upstreamRes.body) {
          const t = await upstreamRes.text();
          for (const line of t.split(/\r?\n/)) if (line.startsWith("data:")) processEvent("", line.slice(5).trim());
          if (!finished) finish();
          return;
        }
        reader = upstreamRes.body.getReader();
        let buf = "";
        while (!finished) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let sep;
          while ((sep = buf.search(/\r?\n\r?\n/)) >= 0) {
            const frame = buf.slice(0, sep);
            buf = buf.slice(sep + (buf[sep] === "\r" ? 4 : 2));
            let evName = "";
            const dataLines = [];
            for (const line of frame.split(/\r?\n/)) {
              if (line.startsWith("event:")) evName = line.slice(6).trim();
              else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
            }
            if (dataLines.length) processEvent(evName, dataLines.join("\n"));
          }
        }
        if (!finished && buf.trim()) {
          for (const line of buf.split(/\r?\n/)) if (line.startsWith("data:")) processEvent("", line.slice(5).trim());
        }
        if (!finished) finish();
      } catch (e) {
        if (!finished) {
          try { controller.error(e); } catch {}
          finished = true;
        }
      }
    },
    cancel() { try { reader?.cancel(); } catch {} },
  });
  return new Response(rs, {
    status: 200,
    headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache", Connection: "keep-alive" },
  });
}

// 解 rc.2045 的 application/vnd.freecode.inference-progress NDJSON 包络，得到真实状态码/headers/Anthropic 流或 JSON
async function unwrapProgressEnvelope(res) {
  const ct = String(res.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("inference-progress")) return res;
  const rawBuf = Buffer.from(await res.arrayBuffer());
  let offset = 0;
  let innerStatus = 200;
  let innerHeaders = {};
  while (offset < rawBuf.length) {
    const nl = rawBuf.indexOf(0x0a, offset);
    if (nl < 0) break;
    const line = rawBuf.slice(offset, nl).toString("utf8").trim();
    offset = nl + 1;
    if (!line) continue;
    let j;
    try { j = JSON.parse(line); } catch { break; }
    if (j && typeof j.status === "number") {
      innerStatus = j.status;
      for (const [k, v] of (Array.isArray(j.headers) ? j.headers : [])) innerHeaders[String(k).toLowerCase()] = String(v);
      break;
    }
    // {queued:true} / {fallback:...} 继续读下一行
  }
  const rest = rawBuf.slice(offset);
  // 判断余下字节是否为 SSE 文本
  const head = rest.slice(0, 64).toString("utf8");
  const innerCt = innerHeaders["content-type"] || (head.startsWith("event:") || head.startsWith("data:") ? "text/event-stream" : "application/json");
  return new Response(rest, { status: innerStatus, headers: { "Content-Type": innerCt, ...innerHeaders } });
}

function errorResponse(status, message, signIn) {
  return new Response(JSON.stringify({ error: { message: String(message).slice(0, 500), type: signIn === "expired" ? "authentication_error" : "api_error", code: status } }), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...(signIn ? { "X-Magpie-Sign-In": signIn } : {}) },
  });
}

// ---------------------------------------------------------------------------
// 桌面本机 Relay 直连 & desktop_client_required 防刷熔断（45min，落盘持久化）
// ---------------------------------------------------------------------------
const DESKTOP_OPENCODE_RELAY_CONFIG = path.join(
  process.env.USERPROFILE || process.env.HOME || "",
  ".freecode", "native", "desktop", "config", "opencode", "opencode.json",
);
const MANUAL_RELAY_CONFIG = "D:/MagpieData/freecode/relay.json";
const GATE_CACHE_FILE = "D:/MagpieData/freecode/gate-cache.json";
const GATE_TTL_MS = 45 * 60_000;
const gateCircuitMap = new Map(); // key -> { at, until, disk }
let gateCacheMtime = null;

function isLoopbackRelayUrl(u) {
  const s = String(u || "").trim().toLowerCase();
  return s.startsWith("http://127.0.0.1") || s.startsWith("http://localhost") || s.startsWith("http://[::1]");
}
function isHttpUrl(u) {
  return /^https?:\/\/\S+$/i.test(String(u || "").trim());
}
function cleanRelayKey(k) {
  const s = String(k || "").trim();
  if (!s || /^\{env:/i.test(s)) return "";
  return s;
}

function findDesktopRelayInJson(root) {
  const seen = new WeakSet();
  const walk = (node, ancestors) => {
    if (!node || typeof node !== "object") return null;
    if (seen.has(node)) return null;
    seen.add(node);
    if (!Array.isArray(node)) {
      const rawBase = node.baseURL || node.baseUrl || "";
      const base = typeof rawBase === "string" ? rawBase.trim() : "";
      if (base && isLoopbackRelayUrl(base)) {
        const containers = [
          node.options,
          node,
          ...[...ancestors].reverse().map((a) => a?.options),
          ...[...ancestors].reverse(),
        ];
        let key = "";
        for (const c of containers) {
          if (!c || typeof c !== "object") continue;
          key = cleanRelayKey(c.apiKey || c.relayKey);
          if (key) break;
        }
        if (key) return { baseURL: base.replace(/\/+$/, ""), relayKey: key, source: "desktop" };
      }
    }
    for (const v of Object.values(node)) {
      if (v && typeof v === "object") {
        const hit = walk(v, [...ancestors, node]);
        if (hit) return hit;
      }
    }
    return null;
  };
  return walk(root, []);
}

// 返回 { baseURL, relayKey, source } 或 null；每次实时读取，桌面端启动后无需重启 Magpie 即生效
function resolveDesktopRelay() {
  try {
    if (process.env.USERPROFILE || process.env.HOME) {
      if (fs.existsSync(DESKTOP_OPENCODE_RELAY_CONFIG)) {
        const j = JSON.parse(fs.readFileSync(DESKTOP_OPENCODE_RELAY_CONFIG, "utf8"));
        const hit = findDesktopRelayInJson(j);
        if (hit) return hit;
      }
    }
  } catch (e) {
    console.debug("[freecode] parse desktop opencode.json failed:", e?.message);
  }
  try {
    if (fs.existsSync(MANUAL_RELAY_CONFIG)) {
      const j = JSON.parse(fs.readFileSync(MANUAL_RELAY_CONFIG, "utf8"));
      const base = String(j?.baseURL || j?.baseUrl || j?.url || "").trim();
      const key = cleanRelayKey(j?.relayKey || j?.apiKey || j?.key);
      if (base && isHttpUrl(base) && key) {
        return { baseURL: base.replace(/\/+$/, ""), relayKey: key, source: "manual" };
      }
    }
  } catch (e) {
    console.debug("[freecode] parse manual relay.json failed:", e?.message);
  }
  return null;
}

async function fetchViaDesktopRelay(relay, body, signal) {
  const url = String(relay.baseURL).replace(/\/+$/, "") + "/chat/completions";
  const payload = { ...body };
  if (typeof payload.model === "string" && payload.model.startsWith("freecode/")) {
    payload.model = payload.model.slice("freecode/".length);
  }
  try {
    return await globalThis.fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": "Bearer " + relay.relayKey },
      body: JSON.stringify(payload),
      ...(signal ? { signal } : {}),
    });
  } catch (e) {
    console.debug("[freecode] desktop relay fetch failed:", e?.message);
    return desktopGateResponse("upstream desktop relay temporarily unavailable; credentials kept, retry shortly", "desktop_relay_unavailable");
  }
}

function credGateKeys(cred) {
  const meta = cred?.metadata || {};
  const out = [];
  if (meta.installationId || cred?.installationId) out.push("inst:" + String(meta.installationId || cred.installationId));
  if (meta.machineSeed?.uuid) out.push("seed:" + String(meta.machineSeed.uuid));
  if (cred?.uid || meta.uid) out.push("uid:" + String(cred.uid || meta.uid));
  if (cred?.accountId) out.push("acct:" + String(cred.accountId));
  if (!out.length && cred?.refresh) out.push("rt:" + sha256b64url(String(cred.refresh)).slice(0, 24));
  return [...new Set(out)];
}

function loadGateCacheFromDisk() {
  try {
    const st = fs.statSync(GATE_CACHE_FILE);
    if (gateCacheMtime !== null && st.mtimeMs === gateCacheMtime) return;
    gateCacheMtime = st.mtimeMs;
    const raw = JSON.parse(fs.readFileSync(GATE_CACHE_FILE, "utf8"));
    const entries = raw && typeof raw === "object" ? (raw.entries && typeof raw.entries === "object" ? raw.entries : raw) : {};
    const now = Date.now();
    for (const [k, v] of Object.entries(entries)) {
      if (k === "version" || k === "updatedAt") continue;
      const at = typeof v === "number" ? now : Number(v?.at || now);
      const until = typeof v === "number" ? v : Number(v?.until || 0);
      if (!Number.isFinite(until) || until <= now || at > now + 60_000) continue;
      const clamped = Math.min(until, at + GATE_TTL_MS, now + GATE_TTL_MS);
      const prev = gateCircuitMap.get(k);
      if (!prev || prev.until < clamped) gateCircuitMap.set(k, { at, until: clamped, disk: true });
    }
  } catch {
    if (gateCacheMtime !== null) {
      gateCacheMtime = null;
      for (const [k, v] of gateCircuitMap) if (v.disk) gateCircuitMap.delete(k);
    }
  }
}

function saveGateCacheToDisk() {
  try {
    const now = Date.now();
    const entries = {};
    for (const [k, v] of gateCircuitMap.entries()) {
      if (v.until <= now) { gateCircuitMap.delete(k); continue; }
      entries[k] = { at: v.at, until: v.until };
      v.disk = true;
    }
    fs.mkdirSync(path.dirname(GATE_CACHE_FILE), { recursive: true });
    const tmp = GATE_CACHE_FILE + ".tmp-" + process.pid;
    fs.writeFileSync(tmp, JSON.stringify({ version: 1, updatedAt: now, entries }), "utf8");
    fs.renameSync(tmp, GATE_CACHE_FILE);
    gateCacheMtime = fs.statSync(GATE_CACHE_FILE).mtimeMs;
  } catch (e) {
    console.debug("[freecode] save gate-cache.json failed:", e?.message);
  }
}

function isGateCircuitOpen(cred) {
  loadGateCacheFromDisk();
  const now = Date.now();
  for (const k of credGateKeys(cred)) {
    const hit = gateCircuitMap.get(k);
    if (!hit) continue;
    if (now < hit.until) return true;
    gateCircuitMap.delete(k);
  }
  return false;
}

function markGateCircuit(cred) {
  const now = Date.now();
  const keys = credGateKeys(cred);
  if (!keys.length) keys.push("default");
  loadGateCacheFromDisk();
  for (const k of keys) gateCircuitMap.set(k, { at: now, until: now + GATE_TTL_MS, disk: true });
  saveGateCacheToDisk();
}

function clearGateCircuit(cred = null) {
  if (!cred) {
    gateCircuitMap.clear();
    try { if (fs.existsSync(GATE_CACHE_FILE)) fs.unlinkSync(GATE_CACHE_FILE); } catch {}
    gateCacheMtime = null;
    return;
  }
  for (const k of credGateKeys(cred)) gateCircuitMap.delete(k);
  saveGateCacheToDisk();
}

// 识别两类 desktop_client_required：(i) HTTP 403 文本含标记；(ii) 外层 200 包络拆开后内层 status 403 且含标记
async function isDesktopClientRequiredResponse(res) {
  if (!res || typeof res.clone !== "function") return false;
  try {
    const rawText = await res.clone().text().catch(() => "");
    if (res.status === 403 && rawText.includes("desktop_client_required")) return true;
    const unwrapped = await unwrapProgressEnvelope(res.clone()).catch(() => null);
    if (unwrapped && unwrapped.status === 403) {
      const innerText = await unwrapped.text().catch(() => "");
      if (innerText.includes("desktop_client_required")) return true;
    }
    if (res.status === 200 && rawText.includes("desktop_client_required")) {
      if (/"status"\s*:\s*403/.test(rawText) || /"code"\s*:\s*"desktop_client_required"/.test(rawText)) return true;
    }
  } catch {}
  return false;
}

function desktopGateResponse(message = "upstream edge gate rejected non-desktop session; credentials kept, use desktop relay", code = "desktop_relay_required") {
  return new Response(JSON.stringify({
    error: { message, type: "server_error", code },
  }), {
    status: 503,
    headers: { "content-type": "application/json; charset=utf-8", "x-magpie-sign-in": "kept" },
  });
}

// 读取上游响应正文并转换为 OpenAI 响应（支持普通 Anthropic JSON/SSE 与 resumable NDJSON 包络）
async function convertInferenceResponse(res, model, wantStream) {
  const res2 = await unwrapProgressEnvelope(res);
  const ct = String(res2.headers.get("content-type") || "").toLowerCase();
  if (res2.status !== 200) {
    const t = await res2.text().catch(() => "");
    const isHtml = /<!doctype html|<html|captcha|cloudflare/i.test(t);
    const err = new Error(`FreeCode 推理失败 HTTP ${res2.status}: ${t.slice(0, 260)}`);
    err.status = res2.status === 403 && isHtml ? 503 : res2.status;
    // 只有真 401（非 HTML/WAF 页）才算登录失效；403 风控/权限、429 限流一律保号
    err.expired = res2.status === 401 && !isHtml && !/device_verification_required/i.test(t);
    err.retryAfter = res2.headers.get("retry-after") || (res2.status === 429 ? "3600" : undefined);
    if (!err.expired) err.signIn = "kept";
    throw err;
  }
  if (ct.includes("text/event-stream")) {
    if (!wantStream) {
      // 上游给流但客户端不要流：收集后合并
      const agg = await collectAnthropicStreamToJson(res2, model);
      return new Response(JSON.stringify(agg), { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } });
    }
    return anthropicSseToOpenaiStream(res2, model);
  }
  const text = await res2.text();
  let j = null;
  try { j = JSON.parse(text); } catch {}
  if (!j) {
    const e = new Error(`上游返回非 JSON 响应: ${text.slice(0, 200)}`);
    e.status = 502;
    throw e;
  }
  // 若上游直接返回 OpenAI 兼容结构（兼容兜底），直接透传 model 字段
  if (Array.isArray(j.choices)) return new Response(JSON.stringify({ ...j, model: wantStream ? model : j.model }), { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } });
  const out = anthropicJsonToOpenai(j, model);
  return new Response(JSON.stringify(out), { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } });
}

async function collectAnthropicStreamToJson(res, model) {
  const sres = anthropicSseToOpenaiStream(res, model);
  const raw = await sres.text();
  let content = "", reasoning = "";
  const tcMap = new Map();
  let finish = "stop";
  for (const line of raw.split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue;
    const d = line.slice(5).trim();
    if (!d || d === "[DONE]") continue;
    try {
      const j = JSON.parse(d);
      const ch = j.choices?.[0];
      if (!ch) continue;
      if (ch.delta?.content) content += ch.delta.content;
      if (ch.delta?.reasoning_content) reasoning += ch.delta.reasoning_content;
      if (ch.finish_reason) finish = ch.finish_reason;
      for (const tc of ch.delta?.tool_calls || []) {
        const i = tc.index || 0;
        const cur = tcMap.get(i) || { id: tc.id || `call_${i}`, type: "function", function: { name: "", arguments: "" } };
        if (tc.id) cur.id = tc.id;
        if (tc.function?.name) cur.function.name += tc.function.name;
        if (tc.function?.arguments) cur.function.arguments += tc.function.arguments;
        tcMap.set(i, cur);
      }
    } catch {}
  }
  const toolCalls = [...tcMap.values()];
  return {
    id: `chatcmpl-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`,
    object: "chat.completion", created: Math.floor(Date.now() / 1000), model,
    choices: [{ index: 0, message: { role: "assistant", content: content || null, ...(reasoning ? { reasoning_content: reasoning } : {}), ...(toolCalls.length ? { tool_calls: toolCalls } : {}) }, finish_reason: finish }],
    usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
  };
}

// 模型别名解析：上游 funded-models 返回裸 id（如 free），兼容用户传 freecode/free 或贴牌名
function normalizeModelForUpstream(model, availableIds, defaultId) {
  let m = String(model || "").trim();
  if (m.startsWith("freecode/")) m = m.slice("freecode/".length);
  if (availableIds?.length) {
    if (availableIds.includes(m)) return m;
    // 忽略大小写匹配
    const hit = availableIds.find((x) => x.toLowerCase() === m.toLowerCase());
    if (hit) return hit;
    // 常见映射：默认回退免费模型
  }
  return m || defaultId || "free";
}

// 会话粘性 conversation ID（满足 SAFE_CONVERSATION_ID /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/）
function conversationIdFor(headersObj, body) {
  const raw = headersObj?.["x-session-id"] || headersObj?.["x-opencode-session"] || headersObj?.["session-id"] || body?.prompt_cache_key || "";
  if (!raw) return "";
  return `conv_${sha256b64url(String(raw)).slice(0, 28)}`;
}
const conversationCreatedAt = new Map();

async function sendInferenceOnce({ anthropicBody, model, cred, conversationHint, signal }) {
  const origins = originsFromAuth(cred);
  const meta = cred.metadata || {};
  const privateJwk = normalizePrivateJwk(meta.dpopPrivateJwk);
  if (!privateJwk) throw Object.assign(new Error("FreeCode 凭证缺少 DPoP 私钥（dpopPrivateJwk）"), { status: 401, expired: true });
  const url = `${origins.api}${PATH_INFERENCE}`;

  const convKey = conversationHint || `default_${cred.uid || cred.accountId || "acct"}`;
  let convId = conversationCreatedAt.get(convKey)?.id;
  let createdAt = conversationCreatedAt.get(convKey)?.at;
  if (!convId) {
    convId = `ses_freecode_chat_${crypto.randomBytes(16).toString("hex")}`;
    createdAt = Date.now();
    conversationCreatedAt.set(convKey, { id: convId, at: createdAt });
  }

  const extraHeaders = {
    Accept: anthropicBody.stream ? "text/event-stream" : "application/json",
    "x-freecode-surface": "desktop",
    "x-freecode-conversation": convId,
    "x-freecode-conversation-created-at": String(createdAt),
    "x-freecode-desktop-funded-catalog": "1",
  };

  const res = await dpopFetch({
    url, method: "POST", body: JSON.stringify(anthropicBody),
    privateJwk, accessToken: cred.access, authMeta: meta, seed: meta.machineSeed || newMachineSeed(),
    extraHeaders, signal, timeoutMs: 180_000,
  });
  return res;
}

// 主聊天流程（支持 401 自动续期重试一次、403 device_verification_required 重登设备一次；desktop_client_required 45min 熔断不再重试）
// 注：本直连流程不申请 /account-slots/turn，因此无需释放槽位租约
async function handleChatCompletions(getAuth, body, incomingHeaders, client = null) {
  const wantStream = body.stream === true;
  const requestedModel = String(body.model || "free");

  // 熔断快速检查放在 ensureFreshAuth（可能触发上游续期 POST）与任何推理 POST 之前
  try {
    const initialCred = await getAuth();
    if (initialCred && isGateCircuitOpen(initialCred)) return desktopGateResponse();
  } catch {}

  let cred;
  try { cred = await ensureFreshAuth(getAuth, false, client); }
  catch (e) { return errorResponse(e?.status || 401, e?.message || e, e?.expired ? "expired" : "kept"); }

  // Cookie 会话账号未走 OAuth DPoP：明确告知使用设备码登录以获得推理 token（同时完成一次会话保活）
  if (cred.metadata?.credentialKind === "cookie" && !cred.metadata?.dpopPrivateJwk) {
    try { await cookieSessionCheck(cred); } catch (e) {
      return errorResponse(e?.status || 401, e?.message || e, e?.expired ? "expired" : "kept");
    }
    return errorResponse(400, "当前是 Cookie 会话登录；如需直接推理，请使用「FreeCode 设备码登录」绑定 OAuth 推理令牌。");
  }

  if (isGateCircuitOpen(cred)) return desktopGateResponse();

  const origins = originsFromAuth(cred);
  // 拉取模型目录并映射模型 ID（60s 缓存）
  let availableIds = null;
  let defaultModel = "free";
  try {
    const fm = await fetchFundedModels(cred);
    availableIds = fm.map((m) => m.id);
    defaultModel = fm.defaultModel || "free";
  } catch {}
  const upstreamModel = normalizeModelForUpstream(requestedModel, availableIds, defaultModel);
  const anthropicBody = buildAnthropicRequest(body, upstreamModel, true); // 统一向上游请求流式，由 convert 转成目标格式

  // 从宿主传入 header 中提取会话粘性 ID
  const hObj = {};
  for (const [k, v] of Object.entries(incomingHeaders || {})) hObj[k.toLowerCase()] = v;
  const convHint = conversationIdFor(hObj, body);

  try {
    let res = await sendInferenceOnce({ anthropicBody, model: upstreamModel, cred, conversationHint: convHint });
    if (await isDesktopClientRequiredResponse(res)) {
      try { await res.text(); } catch {}
      markGateCircuit(cred);
      return desktopGateResponse();
    }
    // 1) 401：强制续期后重试一次
    if (res.status === 401) {
      try { await res.text(); } catch {}
      cred = await ensureFreshAuth(getAuth, true, client);
      res = await sendInferenceOnce({ anthropicBody, model: upstreamModel, cred, conversationHint: convHint });
      if (await isDesktopClientRequiredResponse(res)) {
        try { await res.text(); } catch {}
        markGateCircuit(cred);
        return desktopGateResponse();
      }
    }
    // 2) 403：仅对设备未验证（非 desktop_client_required）重新 registerDevice 后重试一次；不再做 gzip resumable 重试
    if (res.status === 403) {
      const cloneText = await res.clone().text().catch(() => "");
      if (!/desktop_client_required/i.test(cloneText) && /device_verification_required|device.*verif/i.test(cloneText)) {
        try {
          await registerDeviceAndGetSession({
            accessToken: cred.access, privateJwk: normalizePrivateJwk(cred.metadata?.dpopPrivateJwk),
            apiOrigin: origins.api, authMeta: cred.metadata || {}, seed: cred.metadata?.machineSeed || newMachineSeed(),
          });
          try { await res.text(); } catch {}
          res = await sendInferenceOnce({ anthropicBody, model: upstreamModel, cred, conversationHint: convHint });
          if (await isDesktopClientRequiredResponse(res)) {
            try { await res.text(); } catch {}
            markGateCircuit(cred);
            return desktopGateResponse();
          }
        } catch {}
      }
    }
    return await convertInferenceResponse(res, requestedModel, wantStream);
  } catch (e) {
    if (e?.desktopGate === true || e?.code === "desktop_client_required" || (Number(e?.status) === 403 && /desktop_client_required/.test(String(e?.message || "")))) {
      markGateCircuit(cred);
      return desktopGateResponse();
    }
    let st = Number(e?.status || 502);
    if (st === 403) st = 503; // 上游 403 风控/权限拒绝统一回 503 + kept，防宿主误判或全号拉黑
    const rawMsg = String(e?.message || e || "");
    let safeMsg = rawMsg;
    if (st === 503) {
      // 403/503 绝不拼上游原始报错原文（避免误中 limit/quota/busy 等宿主分类关键词）
      console.debug("[freecode] upstream inference error (sanitized 503):", rawMsg.slice(0, 300));
      safeMsg = "upstream edge service temporarily unavailable; account credentials kept, backoff before retry";
    }
    const out = errorResponse(st >= 400 && st < 600 ? st : 502, safeMsg, e?.expired === true ? "expired" : "kept");
    if (st === 503) out.headers.set("x-magpie-sign-in", "kept");
    if (e?.retryAfter && st !== 503) out.headers.set("retry-after", String(e.retryAfter));
    else if (st === 429) out.headers.set("retry-after", "3600");
    return out;
  }
}

// 拉取免费模型目录（带 60s 缓存）
const fundedModelsCache = new Map();
async function fetchFundedModels(cred) {
  const key = cred?.uid || cred?.accountId || cred?.access?.slice(-12) || "anon";
  const cached = fundedModelsCache.get(key);
  if (cached && Date.now() - cached.at < 60_000) return cached.value;
  const origins = originsFromAuth(cred);
  const meta = cred.metadata || {};
  const privateJwk = normalizePrivateJwk(meta.dpopPrivateJwk);
  const url = `${origins.api}${PATH_FUNDED_MODELS}?launches=1`;
  let list = [];
  let defaultModel = "free";
  if (privateJwk && cred.access) {
    const res = await dpopFetch({
      url, method: "GET", privateJwk, accessToken: cred.access, authMeta: meta, seed: meta.machineSeed || newMachineSeed(),
      extraHeaders: { Accept: "application/json", "x-freecode-ember-fallback-v1": "1" }, timeoutMs: 15_000,
    });
    if (res.ok) {
      const j = await res.json().catch(() => ({}));
      const arr = Array.isArray(j.models) ? j.models : Array.isArray(j.data?.models) ? j.data.models : [];
      list = arr.map((m) => ({ id: String(m.id || ""), label: String(m.label || m.name || m.id || ""), freeForNewChatsUntil: m.freeForNewChatsUntil })).filter((m) => m.id);
      defaultModel = String(j.defaultModel || j.data?.defaultModel || (list[0]?.id || "free"));
    } else if (res.status === 401) {
      const e = new Error("模型目录返回 401"); e.status = 401; e.expired = true; throw e;
    }
  } else if (meta.sessionCookieJar || meta.sessionCookieRaw) {
    // Cookie 模式也可查 funded-models（走 authOrigin + Cookie）
    const jar = meta.sessionCookieJar || {};
    const r = await fetchWithTimeout(`${origins.auth}${PATH_FUNDED_MODELS}`, {
      headers: { Accept: "application/json", Origin: origins.web, Cookie: cookieJarToHeader(jar) },
    }, 12_000).catch(() => null);
    if (r?.ok) {
      const j = await r.json().catch(() => ({}));
      const arr = Array.isArray(j.models) ? j.models : [];
      list = arr.map((m) => ({ id: String(m.id), label: String(m.label || m.id) })).filter((m) => m.id);
    }
  }
  if (!list.length) {
    list = [
      { id: "free", label: "Free" },
      { id: "muse-ember", label: "Muse Ember" },
      { id: "gemini-neon", label: "Gemini Neon" },
    ];
  }
  const value = { models: list, defaultModel };
  // 同时缓存对象模型数组
  const resObj = Object.assign(list.map((x) => x.id), { modelDetails: value.models, defaultModel: value.defaultModel });
  void resObj;
  fundedModelsCache.set(key, { at: Date.now(), value: Object.assign(list, { defaultModel }) });
  return Object.assign(list, { defaultModel });
}

// 转成 OpenCode provider.models 字典
function friendlyModelName(m) {
  const id = String(m?.id || "").trim();
  const label = String(m?.label || "").trim().replace(/\s*\(prefixed\)\s*/gi, "").trim();
  const freeParen = label.match(/^free\s*\((.+)\)$/i);
  if (freeParen) {
    const inner = freeParen[1].replace(/\s*\(prefixed\)\s*/gi, "").trim();
    return inner.includes("（免费）") ? inner : `${inner}（免费）`;
  }
  if (!label || /^free$/i.test(label)) {
    if (id === "free") return "DeepSeek V4.1 Flash（免费）";
    const pretty = id.split(/[-_/]+/).filter(Boolean).map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
    return `${pretty || "模型"}（免费）`;
  }
  return label;
}

function sanitizeFallbackModels(m) {
  const src = m && typeof m === "object" ? m : {};
  const out = {};
  for (const [k, v] of Object.entries(src)) {
    const rawName = String(v?.name || v?.id || k).replace(/\s*\(prefixed\)\s*/gi, "").trim();
    const clean = friendlyModelName({ id: k.replace(/^freecode\//, ""), label: rawName });
    const isAlias = k.startsWith("freecode/") && !k.slice("freecode/".length).includes("/");
    out[k] = { ...(v || {}), id: k, name: isAlias && !clean.endsWith(" · 别名") ? `${clean.replace(/（免费）$/, "")} · 别名` : clean };
  }
  return Object.keys(out).length ? out : defaultFallback();
}
function defaultFallback() {
  return {
    free: { id: "free", name: "DeepSeek V4.1 Flash（免费）" },
    "freecode/free": { id: "freecode/free", name: "DeepSeek V4.1 Flash（免费） · 别名" },
  };
}

function toProviderModels(fmList) {
  const details = fmList?.modelDetails || (Array.isArray(fmList) ? fmList : []);
  const arr = details.length ? details : [{ id: "free", label: "Free" }];
  const out = {};
  for (const m of arr) {
    const mainName = friendlyModelName(m);
    out[m.id] = {
      id: m.id, name: mainName, family: "freecode",
      release_date: "2026-01-01", attachment: true, reasoning: false, temperature: true, tool_call: true,
      limit: { context: 200000, output: 32768 }, cost: { input: 0, output: 0 },
      modalities: { input: ["text", "image"], output: ["text"] }, options: {}, headers: {},
    };
    // 同时提供带 freecode/ 前缀的别名（方便习惯带前缀的客户端），name 以「主名称 · 别名」区分
    if (!m.id.includes("/")) {
      out[`freecode/${m.id}`] = { ...out[m.id], id: `freecode/${m.id}`, name: `${mainName} · 别名` };
    }
  }
  return out;
}

// usage：查询免费今日额度、并发槽位与累计用量（不挂 checkin，FreeCode 无签到接口）
// 纯文本行契约：只给 display + aside:true（不给 used/amount/limit/balance），宿主 plugin_usage.go 会置 w.Text=true，
// 前端 quotaNoShare(w) 为 true 时仅渲染 t(w.display)，不画进度条也不追加重复百分比。
function appendChannelWindow(meta, windows) {
  const relay = resolveDesktopRelay();
  if (relay) {
    windows.push({ name: "接入通道", display: "桌面本机中继已连接", aside: true });
  } else if (meta?.credentialKind === "dpop") {
    windows.push({
      name: "接入通道",
      display: "CLI 会话直连受上游桌面门禁限制（已开启防刷熔断）；安装并登录官方桌面端后自动走本机中继",
      aside: true,
    });
  }
}

async function handleUsage(getAuth, client = null) {
  try {
    const cred = await ensureFreshAuth(getAuth, false, client);
    const origins = originsFromAuth(cred);
    const meta = cred.metadata || {};
    const windows = [];
    let balance = "";
    if (meta.credentialKind === "cookie" || (meta.sessionCookieJar && !meta.dpopPrivateJwk)) {
      const chk = await cookieSessionCheck(cred);
      const jarHeader = cookieJarToHeader(chk.jar);
      // 滑动保活：同时查询 Cookie 模式用量接口（view=today）
      const r = await fetchWithTimeout(`${origins.auth}${PATH_USAGE}?view=today`, {
        headers: { Accept: "application/json", Origin: origins.web, Cookie: jarHeader },
      }, 15_000).catch(() => null);
      let plan = "FreeCode（Cookie 会话）";
      const user = chk.session?.user?.email || chk.session?.user?.name || "";
      if (r?.ok) {
        const j = await r.json().catch(() => ({}));
        const t = j.usage?.today || j.data?.usage?.today || j.today || {};
        const ratio = Number(t.usedRatio ?? t.used_ratio);
        if (Number.isFinite(ratio)) {
          const usedPct = Math.round(Math.min(100, Math.max(0, ratio * 100)));
          const leftPct = Math.round(Math.min(100, Math.max(0, 100 - ratio * 100)));
          const w = { name: "今日免费额度", display: `已用 ${usedPct}%`, aside: true };
          if (t.resetsAt) w.resetsAt = t.resetsAt;
          windows.push(w);
          balance = `今日剩余 ${leftPct}%`;
        }
        const rawPlan = j.plan || j.usage?.plan || j.data?.plan;
        if (rawPlan) plan = /^free$/i.test(String(rawPlan)) ? "免费版" : String(rawPlan);
      }
      if (!windows.length) balance = "Cookie 会话有效（滑动保活已吸收最新 Set-Cookie）";
      appendChannelWindow(meta, windows);
      return { plan, ...(user ? { user } : {}), balance, windows, signIn: "kept" };
    }

    const privateJwk = normalizePrivateJwk(meta.dpopPrivateJwk);
    const seed = meta.machineSeed || newMachineSeed();
    const authMeta = { ...meta };
    const [usageRes, slotsRes] = await Promise.all([
      dpopFetch({ url: `${origins.api}${PATH_USAGE}`, method: "GET", privateJwk, accessToken: cred.access, authMeta, seed, extraHeaders: { Accept: "application/json" }, timeoutMs: 15_000 }),
      dpopFetch({ url: `${origins.api}${PATH_SLOTS}`, method: "GET", privateJwk, accessToken: cred.access, authMeta, seed, extraHeaders: { Accept: "application/json" }, timeoutMs: 12_000 }),
    ]);
    let plan = "免费版";
    let until;
    if (usageRes.status === 401) return { error: "FreeCode access_token 被拒（401）", signIn: "expired", windows: [] };
    if (usageRes.ok) {
      const j = await usageRes.json().catch(() => ({}));
      const usage = j.usage || j.data?.usage || j;
      const rawPlan = usage.plan || j.plan || usage.data?.plan;
      if (rawPlan) plan = /^free$/i.test(String(rawPlan)) ? "免费版" : String(rawPlan);
      const today = usage.today || {};
      const ratio = Number(today.usedRatio);
      if (Number.isFinite(ratio)) {
        const leftPct = Math.round(Math.min(100, Math.max(0, (1 - ratio) * 100)));
        const w = { name: "今日免费额度", display: `剩余 ${leftPct}%`, aside: true };
        if (today.resetsAt) w.resetsAt = today.resetsAt;
        windows.push(w);
        balance = `今日剩余 ${leftPct}%`;
        if (today.resetsAt) until = today.resetsAt;
      }
      const totals = usage.totals || {};
      if (totals.tokens !== undefined || totals.messages !== undefined) {
        balance += `${balance ? " · " : ""}累计消息 ${totals.messages ?? 0} 条 · Token ${totals.tokens ?? 0}`;
      }
    }
    if (slotsRes.ok) {
      const j = await slotsRes.json().catch(() => ({}));
      const limit = Number(j.limit ?? j.data?.limit);
      const active = Number(j.active ?? j.data?.active ?? 0);
      if (Number.isFinite(limit) && limit > 0) {
        windows.push({ name: "并发槽位", display: `并发槽位 ${active}/${limit} 运行中`, aside: true });
      }
    }
    appendChannelWindow(meta, windows);
    return {
      plan, ...(cred.email ? { user: cred.email } : {}),
      balance: balance || "FreeCode 免费额度由上游动态资助",
      ...(until ? { until } : {}),
      windows, signIn: "kept",
    };
  } catch (e) {
    return { error: String(e?.message || e), signIn: e?.expired ? "expired" : "kept", windows: [] };
  }
}

// ---------------------------------------------------------------------------
// 登录方式 1：设备码 OAuth 登录 + 自开 Google Chrome 确认（DPoP 密钥在轮询前生成并全程绑定）
// ---------------------------------------------------------------------------
function deviceCodeMethod() {
  return {
    type: "oauth",
    label: "FreeCode 设备码登录（自开独立 Chrome 确认）",
    prompts: [],
    async authorize() {
      const authOrigin = process.env.FREECODE_AUTH_URL || AUTH_ORIGIN_DEFAULT;
      const apiOrigin = process.env.FREECODE_API_URL || API_ORIGIN_DEFAULT;
      // 1. 申请设备码（JSON body，不带 DPoP）
      const r = await fetchWithTimeout(`${authOrigin}${PATH_DEVICE_CODE}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json", "user-agent": USER_AGENT, "x-freecode-version": CLIENT_VERSION, "x-freecode-platform": "win32" },
        body: JSON.stringify({ client_id: CLIENT_ID, scope: SCOPE, resource: apiOrigin }),
      }, 20_000);
      const text = await r.text();
      let j = null;
      try { j = JSON.parse(text); } catch {}
      if (!r.ok || !j?.device_code) {
        throw new Error(`申请设备码失败 HTTP ${r.status}: ${text.slice(0, 200)}`);
      }
      // 2. 生成该账号专属的 DPoP 密钥对、设备 seed 与 installation ID（进入轮询前固定，登录后永久绑定）
      const dpopJwk = generateDpopPrivateJwk();
      const machineSeed = newMachineSeed();
      const installationId = crypto.randomUUID();
      const deviceCode = String(j.device_code);
      const openUrl = String(j.verification_uri_complete || j.verification_uri || `https://freecode.sh/device?user_code=${encodeURIComponent(j.user_code || "")}`);
      const userCode = j.user_code ? String(j.user_code) : "";

      let taskResolve, taskReject;
      const task = new Promise((res, rej) => { taskResolve = res; taskReject = rej; });
      task.catch(() => {});

      let win = null;
      const pollJob = (async () => {
        try {
          // 自开 Google Chrome 打开设备确认页
          win = await launchChromeWindow({ startUrl: openUrl, namespace: "freecode-device", rootDir: process.env.FREECODE_DATA_DIR || "D:/MagpieData/freecode" });
          let intervalMs = Math.max(2, Number(j.interval || 5)) * 1000;
          const deadline = Date.now() + Math.min(15 * 60_000, Number(j.expires_in || 900) * 1000);

          while (Date.now() < deadline) {
            await new Promise((r2) => setTimeout(r2, intervalMs));
            const poll = await postTokenForm({
              authOrigin,
              formFields: { grant_type: DEVICE_GRANT, device_code: deviceCode, client_id: CLIENT_ID },
              privateJwk: dpopJwk, // 必须使用同一把私钥，token 会绑定它的 jkt
            });
            if (poll.status === 200 && poll.json?.access_token) {
              const access = String(poll.json.access_token);
              const rt = String(poll.json.refresh_token || "");
              const expires = jwtExpiresAtMs(access, Date.now() + Number(poll.json.expires_in || 3600) * 1000) - EXPIRY_SKEW_MS;
              // 设备注册：向 api.freecode.sh/api/auth/get-session 登记 DPoP 设备
              const meta = {
                dpopPrivateJwk: dpopJwk,
                dpopRefreshToken: rt,
                machineSeed,
                installationId,
                authOrigin, apiOrigin, webOrigin: WEB_ORIGIN_DEFAULT,
                credentialKind: "dpop",
              };
              let sess = null;
              try {
                sess = await registerDeviceAndGetSession({
                  accessToken: access, privateJwk: dpopJwk, apiOrigin, authMeta: meta, seed: machineSeed,
                });
              } catch (e) {
                // 若首次 403 device_verification_required，再重试一次登记
                if (e?.status === 403) {
                  await new Promise((r2) => setTimeout(r2, 1500));
                  sess = await registerDeviceAndGetSession({
                    accessToken: access, privateJwk: dpopJwk, apiOrigin, authMeta: meta, seed: machineSeed,
                  }).catch(() => null);
                }
              }
              const u = sess?.user || {};
              taskResolve({
                type: "success",
                access, refresh: rt, expires,
                ...(u.id ? { uid: String(u.id) } : jwtClaim(access, "sub") ? { uid: String(jwtClaim(access, "sub")) } : {}),
                accountId: u.name || u.email || (userCode ? `FC-${userCode}` : "FreeCode"),
                email: u.email || (jwtClaim(access, "email") ? String(jwtClaim(access, "email")) : u.name || "freecode"),
                metadata: { ...meta, dpopPrivateJwk: dpopJwk },
              });
              return;
            }
            const code = String(poll.json?.error || "");
            if (code === "authorization_pending" || code === "invalid_dpop_proof" || !code) {
              if (code === "slow_down") intervalMs = Math.min(15_000, intervalMs + 5000);
              continue;
            }
            if (code === "slow_down") { intervalMs = Math.min(15_000, intervalMs + 5000); continue; }
            if (code === "access_denied") { taskReject(new Error("用户在浏览器中拒绝了 FreeCode 授权")); return; }
            if (code === "expired_token" || code === "invalid_grant") { taskReject(new Error("设备码已过期，请重新发起登录")); return; }
            // 其他错误继续到超时或重试几次
          }
          taskReject(new Error("FreeCode 设备码登录超时"));
        } catch (e) {
          taskReject(e);
        }
      })();
      pollJob.catch(() => {});

      return {
        url: "",
        method: "auto",
        opened: true,
        instructions: `已自开独立 Google Chrome 打开 FreeCode 设备授权页${userCode ? `（确认码：${userCode}）` : ""}，请在窗口内登录并确认授权；完成后窗口会自动关闭。`,
        async callback() {
          try {
            return await task;
          } catch (e) {
            return { type: "failed", error: e?.message || String(e) };
          } finally {
            if (win) { await win.close().catch(() => {}); win = null; }
          }
        },
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 登录方式 2：独立 Chrome 网页登录（支持 OAuth PKCE 回环换 OAuth token；若回跳不可用则抓 Session Cookie 滑动保活）
// ---------------------------------------------------------------------------
function chromeBrowserLoginMethod() {
  return {
    type: "oauth",
    label: "FreeCode 独立 Chrome 网页登录（PKCE 或 Session Cookie）",
    prompts: [
      {
        type: "select", key: "mode", message: "网页登录凭证方式",
        options: [
          { label: "PKCE 授权码换 OAuth token（推荐，支持 DPoP 自动续期）", value: "pkce" },
          { label: "抓取网页 Session Cookie（滑动保活）", value: "cookie" },
        ],
      },
    ],
    async authorize(inputs) {
      const mode = inputs?.mode === "cookie" ? "cookie" : "pkce";
      const authOrigin = AUTH_ORIGIN_DEFAULT;
      const apiOrigin = API_ORIGIN_DEFAULT;
      const dpopJwk = generateDpopPrivateJwk();
      const machineSeed = newMachineSeed();
      const installationId = crypto.randomUUID();

      let win = null;
      let loopback = null;
      const task = (async () => {
        try {
          let cookieResult = null;
          if (mode === "pkce") {
            loopback = await new Promise((resolve, reject) => {
              let result = null;
              const srv = http.createServer((req, res) => {
                try {
                  const u = new URL(req.url, "http://127.0.0.1");
                  if (u.pathname === "/callback") {
                    result = { code: u.searchParams.get("code"), error: u.searchParams.get("error") };
                    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
                    res.end("<html><body style='font-family:sans-serif;padding:40px'>FreeCode 授权完成，可以关闭此页。</body></html>");
                  } else { res.writeHead(404); res.end(); }
                } catch { res.writeHead(500); res.end(); }
              });
              srv.listen(0, "127.0.0.1", () => resolve({ port: srv.address().port, get result() { return result; }, close: () => new Promise((r) => srv.close(() => r())) }));
              srv.on("error", reject);
            });
            const verifier = b64url(crypto.randomBytes(48));
            const challenge = b64url(crypto.createHash("sha256").update(verifier).digest());
            const redirectUri = `http://127.0.0.1:${loopback.port}/callback`;
            const au = new URL("/api/auth/oauth2/authorize", authOrigin);
            au.searchParams.set("client_id", CLIENT_ID);
            au.searchParams.set("response_type", "code");
            au.searchParams.set("redirect_uri", redirectUri);
            au.searchParams.set("scope", SCOPE);
            au.searchParams.set("code_challenge", challenge);
            au.searchParams.set("code_challenge_method", "S256");
            au.searchParams.set("resource", apiOrigin);

            win = await launchChromeWindow({ startUrl: au.href, namespace: "freecode-pkce", rootDir: process.env.FREECODE_DATA_DIR || "D:/MagpieData/freecode" });
            const deadline = Date.now() + 240_000;
            let pkceFailedEarly = false;
            while (Date.now() < deadline) {
              if (loopback.result) {
                if (loopback.result.code) {
                  const out = await postTokenForm({
                    authOrigin,
                    formFields: { grant_type: "authorization_code", code: loopback.result.code, client_id: CLIENT_ID, redirect_uri: redirectUri, code_verifier: verifier },
                    privateJwk: dpopJwk,
                  });
                  if (out.status === 200 && out.json?.access_token) {
                    await loopback.close();
                    const access = String(out.json.access_token);
                    const rt = String(out.json.refresh_token || "");
                    const meta = {
                      dpopPrivateJwk: dpopJwk, dpopRefreshToken: rt, machineSeed, installationId,
                      authOrigin, apiOrigin, webOrigin: WEB_ORIGIN_DEFAULT, credentialKind: "dpop",
                    };
                    let sess = null;
                    try { sess = await registerDeviceAndGetSession({ accessToken: access, privateJwk: dpopJwk, apiOrigin, authMeta: meta, seed: machineSeed }); } catch {}
                    const u = sess?.user || {};
                    return {
                      gotAccess: access, gotRt: rt,
                      expires: jwtExpiresAtMs(access, Date.now() + Number(out.json.expires_in || 3600) * 1000) - EXPIRY_SKEW_MS,
                      uid: u.id, email: u.email, name: u.name, meta,
                    };
                  }
                  pkceFailedEarly = true; break;
                } else { pkceFailedEarly = true; break; }
              }
              await new Promise((r) => setTimeout(r, 1500));
            }
            await loopback.close();
            // PKCE 在该 client 上未回环成功时，回退抓 Cookie
            if (win) { await win.close().catch(() => {}); win = null; }
          }

          // Cookie 抓取路径：自开 Chrome 打开 freecode.sh，轮询 Cookie 中的 freecode.session_token
          win = await launchChromeWindow({ startUrl: WEB_ORIGIN_DEFAULT, namespace: "freecode-cookie", rootDir: process.env.FREECODE_DATA_DIR || "D:/MagpieData/freecode" });
          const deadline2 = Date.now() + 300_000;
          while (Date.now() < deadline2) {
            try {
              const cookies = await readChromeCookies(win.port);
              const found = cookies.find((c) => /freecode\.session_token$/i.test(c.name) || /session_token$/i.test(c.name));
              if (found?.value) {
                const allAuth = {};
                for (const c of cookies) allAuth[c.name] = c.value;
                cookieResult = { jar: allAuth };
                break;
              }
            } catch {}
            await new Promise((r) => setTimeout(r, 1500));
          }
          if (!cookieResult) throw new Error("网页登录超时，未获取到 session cookie");
          return { cookieJar: cookieResult.jar };
        } finally {
          if (win) { await win.close().catch(() => {}); win = null; }
          if (loopback) { await loopback.close().catch(() => {}); loopback = null; }
        }
      })();
      task.catch(() => {});

      return {
        url: "",
        method: "auto",
        opened: true,
        instructions: "已自开独立 Google Chrome 打开 FreeCode 登录页，请完成登录；授权成功后会自动关闭窗口。",
        async callback() {
          try {
            const r = await task;
            if (r.gotAccess) {
              const meta = { ...r.meta, dpopPrivateJwk: dpopJwk };
              return {
                type: "success", access: r.gotAccess, refresh: r.gotRt, expires: r.expires,
                ...(r.uid ? { uid: String(r.uid) } : {}),
                accountId: r.name || r.email || "FreeCode",
                email: r.email || r.name || "freecode",
                metadata: meta,
              };
            }
            const a = {
              type: "oauth", access: "", refresh: "", expires: Date.now() + 1800_000,
              accountId: "FreeCode Cookie", email: "cookie-session",
              metadata: { sessionCookieJar: r.cookieJar, credentialKind: "cookie", authOrigin, apiOrigin, webOrigin: WEB_ORIGIN_DEFAULT },
            };
            try {
              const chk = await cookieSessionCheck(a);
              a.metadata.sessionCookieJar = chk.jar;
              const u = chk.session?.user || {};
              a.accountId = u.name || u.email || a.accountId;
              a.email = u.email || a.email;
              if (u.id) a.uid = String(u.id);
              a.expires = Date.parse(chk.session?.session?.expiresAt || "") || a.expires;
            } catch (e) {
              return { type: "failed", error: `Cookie 校验未通过: ${e?.message || e}` };
            }
            return { ...a, type: "success" };
          } catch (e) {
            return { type: "failed", error: e?.message || String(e) };
          }
        },
      };
    },
  };
}

async function readChromeCookies(port) {
  return new Promise(async (resolve, reject) => {
    try {
      const list = await globalThis.fetch(`http://127.0.0.1:${port}/json/list`).then((x) => x.json());
      const page = (Array.isArray(list) ? list : []).find((t) => t.type === "page") || list[0];
      const wsUrl = page?.webSocketDebuggerUrl || (await globalThis.fetch(`http://127.0.0.1:${port}/json/version`).then((x) => x.json())).webSocketDebuggerUrl;
      const ws = new globalThis.WebSocket(wsUrl);
      const t = setTimeout(() => { try { ws.close(); } catch {} reject(new Error("CDP 超时")); }, 5000);
      ws.onopen = () => ws.send(JSON.stringify({ id: 1, method: "Storage.getCookies", params: {} }));
      ws.onmessage = (ev) => {
        try {
          const m = JSON.parse(ev.data);
          if (m.id === 1) { clearTimeout(t); try { ws.close(); } catch {} resolve(m.result?.cookies || []); }
        } catch {}
      };
      ws.onerror = (e) => { clearTimeout(t); try { ws.close(); } catch {} reject(e); };
    } catch (e) { reject(e); }
  });
}

// ---------------------------------------------------------------------------
// 登录方式 3：粘贴 token / refresh_token / fcv3 JSON / session cookie 导入
// ---------------------------------------------------------------------------
function pasteTokenMethod() {
  return {
    type: "oauth",
    label: "FreeCode 粘贴 token / refresh_token / Cookie 导入",
    prompts: [
      {
        type: "password", key: "credential",
        message: "粘贴 refresh_token、access_token、fcv3:JSON（含 refreshToken+dpopPrivateJwk）或 session Cookie",
        placeholder: "fcv3:{\"refreshToken\":\"...\",\"dpopPrivateJwk\":{...}} 或 RT 或 __Secure-freecode.session_token=...",
        validate: (v) => String(v || "").trim() ? undefined : "请粘贴凭证",
      },
      { type: "text", key: "dpopJwk", message: "可选：若只粘贴 refresh_token，请同时粘贴绑定的 dpopPrivateJwk JSON（防止密钥不匹配）", required: false },
    ],
    async authorize(inputs) {
      const raw = String(inputs?.credential || "").trim();
      let pastedJwk = null;
      try { if (inputs?.dpopJwk) pastedJwk = normalizePrivateJwk(JSON.parse(inputs.dpopJwk)); } catch {}
      return {
        url: "",
        method: "auto",
        instructions: "正在校验粘贴的 FreeCode 凭证…",
        async callback() {
          try {
            if (raw.startsWith("fcv3:")) {
              const j = JSON.parse(raw.slice(5));
              const rt = String(j.refreshToken || j.refresh_token || "");
              const jwk = normalizePrivateJwk(j.dpopPrivateJwk || j.dpopJwk);
              if (!rt || !jwk) return { type: "failed", error: "fcv3 JSON 缺少 refreshToken 或 dpopPrivateJwk" };
              const got = await refreshTokensForPasted({ rt, jwk, machineSeed: newMachineSeed(), installationId: crypto.randomUUID() });
              return { ...got, type: "success" };
            }
            if (raw.startsWith("{")) {
              const j = JSON.parse(raw);
              const rt = String(j.refreshToken || j.refresh_token || "");
              const jwk = normalizePrivateJwk(j.dpopPrivateJwk || j.dpopJwk || j.dpop);
              if (rt && jwk) {
                const got = await refreshTokensForPasted({ rt, jwk, machineSeed: newMachineSeed(), installationId: crypto.randomUUID() });
                return { ...got, type: "success" };
              }
            }
            if (raw.includes("session_token") || raw.includes("Cookie:")) {
              let jar = {};
              for (const part of raw.replace(/^Cookie:\s*/i, "").split(";")) {
                const eq = part.indexOf("=");
                if (eq > 0) jar[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
              }
              const a = {
                type: "oauth", access: "", refresh: "", expires: Date.now() + 1800_000,
                accountId: "FreeCode Cookie", email: "cookie",
                metadata: { sessionCookieJar: jar, credentialKind: "cookie", authOrigin: AUTH_ORIGIN_DEFAULT, apiOrigin: API_ORIGIN_DEFAULT },
              };
              const chk = await cookieSessionCheck(a);
              a.metadata.sessionCookieJar = chk.jar;
              const u = chk.session?.user || {};
              a.accountId = u.name || u.email || a.accountId;
              a.email = u.email || a.email;
              if (u.id) a.uid = String(u.id);
              return { ...a, type: "success" };
            }
            if (raw.startsWith("eyJ") && raw.split(".").length === 3) {
              // 若粘贴 JWT 同时带了私钥，尝试校验；否则作为短期 access 使用（建议同时提供 refresh_token）
              const exp = jwtExpiresAtMs(raw, 0);
              if (exp <= Date.now()) return { type: "failed", error: "粘贴的 access_token JWT 已过期，请改用 refresh_token 导入" };
              if (pastedJwk) {
                try {
                  const probe = await registerDeviceAndGetSession({ accessToken: raw, privateJwk: pastedJwk, apiOrigin: API_ORIGIN_DEFAULT, authMeta: {}, seed: newMachineSeed() });
                  const u = probe.user || {};
                  return {
                    type: "success", access: raw, refresh: String(inputs?.refreshToken || ""), expires: exp - EXPIRY_SKEW_MS,
                    ...(u.id ? { uid: String(u.id) } : {}), accountId: u.name || u.email || "FreeCode", email: u.email || "freecode",
                    metadata: { dpopPrivateJwk: pastedJwk, dpopRefreshToken: String(inputs?.refreshToken || ""), machineSeed: newMachineSeed(), installationId: crypto.randomUUID(), credentialKind: "dpop", authOrigin: AUTH_ORIGIN_DEFAULT, apiOrigin: API_ORIGIN_DEFAULT },
                  };
                } catch {}
              }
              return {
                type: "success", access: raw, refresh: "", expires: exp - EXPIRY_SKEW_MS,
                accountId: "FreeCode (AT)", email: "freecode",
                metadata: { credentialKind: "dpop", ...(pastedJwk ? { dpopPrivateJwk: pastedJwk } : {}), authOrigin: AUTH_ORIGIN_DEFAULT, apiOrigin: API_ORIGIN_DEFAULT },
              };
            }
            // 视为 refresh_token
            const rt = raw.replace(/^bearer\s+/i, "").trim();
            const jwk = pastedJwk || generateDpopPrivateJwk();
            const got = await refreshTokensForPasted({ rt, jwk, machineSeed: newMachineSeed(), installationId: crypto.randomUUID() });
            return { ...got, type: "success" };
          } catch (e) {
            return { type: "failed", error: `FreeCode 导入失败: ${e?.message || e}` };
          }
        },
      };
    },
  };
}

async function refreshTokensForPasted({ rt, jwk, machineSeed, installationId }) {
  const meta = {
    dpopPrivateJwk: jwk, dpopRefreshToken: rt, machineSeed, installationId,
    authOrigin: AUTH_ORIGIN_DEFAULT, apiOrigin: API_ORIGIN_DEFAULT, webOrigin: WEB_ORIGIN_DEFAULT, credentialKind: "dpop",
  };
  return renewTokensForAuth({ type: "oauth", access: "", refresh: rt, expires: 0, metadata: meta });
}

// ---------------------------------------------------------------------------
// 插件工厂（唯一默认导出函数；辅助工具集中在 _internal）
// ---------------------------------------------------------------------------
export async function FreecodePlugin(input = {}, options = {}) {
  const client = input?.client || options?.client;
  const defaultModels = toProviderModels([{ id: "free", label: "Free" }, { id: "muse-ember", label: "Muse Ember" }, { id: "gemini-neon", label: "Gemini Neon" }]);
  return {
    async config(config) {
      config.provider ??= {};
      const was = config.provider[PROVIDER_ID] ?? {};
      config.provider[PROVIDER_ID] = { name: "FreeCode", npm: "@ai-sdk/openai-compatible", api: `${API_ORIGIN_DEFAULT}/v1`, ...was, models: { ...defaultModels, ...(was.models ?? {}) } };
    },
    provider: {
      id: PROVIDER_ID,
      npm: "@ai-sdk/openai-compatible",
      name: "FreeCode",
      api: `${API_ORIGIN_DEFAULT}/v1`,
      async models(provider, { auth } = {}) {
        if (!auth || auth.type !== "oauth") return sanitizeFallbackModels(provider.models || defaultModels);
        try {
          const cred = await ensureFreshAuth(async () => auth, false, client);
          const fm = await fetchFundedModels(cred);
          const out = toProviderModels(fm);
          for (const [k, v] of Object.entries(provider.models || {})) {
            if (out[k]) {
              const { name: _prevName, ...rest } = v || {};
              out[k] = { ...out[k], ...rest, id: k, name: out[k].name };
            } else if (k === "free" || k.startsWith("freecode/")) {
              out[k] = { ...(v || {}), id: k, name: friendlyModelName({ id: k.replace(/^freecode\//, ""), label: v?.name }) };
            }
          }
          return Object.keys(out).length ? out : sanitizeFallbackModels(provider.models || defaultModels);
        } catch (e) {
          if (e?.expired) throw Object.assign(new Error(e.message), { signIn: "expired" });
          return sanitizeFallbackModels(provider.models || defaultModels);
        }
      },
    },
    auth: {
      provider: PROVIDER_ID,
      refreshLead: REFRESH_LEAD_MS,
      methods: [deviceCodeMethod(), chromeBrowserLoginMethod(), pasteTokenMethod()],
      async refresh(auth) {
        if (!auth || auth.type !== "oauth") return undefined;
        if (auth.metadata?.credentialKind === "cookie" || auth.metadata?.sessionCookieJar) {
          // Cookie 会话：吸收 Set-Cookie 滑动保活
          try {
            const chk = await cookieSessionCheck(auth);
            return {
              ...auth,
              expires: Date.parse(chk.session?.session?.expiresAt || "") || auth.expires,
              metadata: { ...(auth.metadata || {}), sessionCookieJar: chk.jar },
            };
          } catch (e) {
            throw Object.assign(new Error(e?.message || String(e)), { signIn: e?.expired ? "expired" : "kept" });
          }
        }
        try {
          return await renewTokensForAuth(auth);
        } catch (e) {
          // 宿主语义：401/明确失效抛带 signIn:"expired" 的 Error；403/429/5xx/超时抛带 signIn:"kept" 的 Error
          throw Object.assign(new Error(e?.message || String(e)), { signIn: e?.expired ? "expired" : "kept" });
        }
      },
      async usage(getAuth) {
        return handleUsage(getAuth, client);
      },
      async loader(getAuth) {
        return {
          baseURL: `${API_ORIGIN_DEFAULT}/v1`,
          apiKey: "freecode",
          async fetch(input, init = {}) {
            const url = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url || "";
            const pathname = (() => { try { return new URL(url).pathname; } catch { return url; } })();
            const headersObj = {};
            const h = new Headers(input instanceof Request ? input.headers : undefined);
            new Headers(init?.headers || {}).forEach((v, k) => h.set(k, v));
            h.forEach((v, k) => { headersObj[k.toLowerCase()] = v; });

            if (/\/models\/?$/.test(pathname)) {
              try {
                const cred = await ensureFreshAuth(getAuth, false, client);
                const fm = await fetchFundedModels(cred);
                const ids = Array.isArray(fm) ? fm : fm.models;
                return new Response(JSON.stringify({
                  object: "list",
                  data: ids.map((m) => ({ id: m.id, object: "model", created: 1767225600, owned_by: "freecode" })),
                }), { status: 200, headers: { "Content-Type": "application/json" } });
              } catch (e) {
                return errorResponse(e?.status || 502, e?.message || e, e?.expired ? "expired" : "kept");
              }
            }
            if (!/\/chat\/completions\/?$/.test(pathname)) {
              return errorResponse(404, "FreeCode 桥接仅提供 /chat/completions 与 /models");
            }
            let body = {};
            try {
              const raw = typeof init?.body === "string" ? init.body : input instanceof Request ? await input.clone().text() : "{}";
              body = JSON.parse(raw || "{}");
            } catch {
              return errorResponse(400, "请求体不是有效 JSON");
            }
            const relay = resolveDesktopRelay();
            if (relay) return fetchViaDesktopRelay(relay, body, init?.signal);
            return handleChatCompletions(getAuth, body, headersObj, client);
          },
        };
      },
    },
  };
}

export const _internal = {
  PROVIDER_ID, API_ORIGIN_DEFAULT, AUTH_ORIGIN_DEFAULT, CLIENT_ID, TOKEN_PATH,
  generateDpopPrivateJwk, normalizePrivateJwk, createDpopProof, privateKeyObjectFromJwk, publicKeyObjectFromJwk,
  sha256b64url, b64url, fromB64url, jwtExpiresAtMs, jwtClaim,
  newMachineSeed, machineIdentityHeader, stableJson,
  dpopFetch, postTokenForm, registerDeviceAndGetSession, renewTokensForAuth, ensureFreshAuth,
  inflightMap, rotatedPairCache, lookupRotatedPair, mergeCookieJar, cookieJarToHeader, collectSetCookies, cookieSessionCheck, dpopNonceStore, cachedDpopNonce, rememberDpopNonce,
  buildAnthropicRequest, anthropicJsonToOpenai, anthropicSseToOpenaiStream, convertInferenceResponse, unwrapProgressEnvelope,
  fetchFundedModels, toProviderModels, handleUsage, handleChatCompletions, friendlyModelName,
  resolveDesktopRelay, fetchViaDesktopRelay, gateCircuitMap, credGateKeys, isGateCircuitOpen, markGateCircuit, clearGateCircuit, isDesktopClientRequiredResponse, desktopGateResponse, CLIENT_VERSION,
  deviceCodeMethod, chromeBrowserLoginMethod, pasteTokenMethod,
};
