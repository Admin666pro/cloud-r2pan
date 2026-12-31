/**
 * 文件夹分享 —— 公开访问端
 *
 * 与单文件分享（/s/:token）独立的一套路由：
 *   GET  /f/:token            → 分享页 HTML（由 pages.ts 的 serveFolderPage 提供）
 *   GET  /f/:token/info      → 分享元信息 JSON（标题、状态、是否需要密码、Turnstile）
 *   POST /f/:token/verify    → 校验密码（可选 Turnstile）→ 颁发浏览/下载令牌 t
 *   GET  /f/:token/list      → 列出目录内容（子目录 + 文件），需 t（如有密码）
 *   GET  /f/:token/download  → 下载某个文件（校验 key 必须在分享前缀内），需 t（如有密码）
 *
 * 鉴权链与单文件分享保持一致：封禁 → 撤销/过期/次数 → 密码 → 流量限额 → 单 IP 重复下载。
 * 令牌命名空间用 "f:" 与单文件分享的 "t" 隔离，防止互相冒用。
 */

import type { Env, FolderShareRow } from "./types";
import { getSettings, addTraffic } from "./settings";
import { parseUA } from "./ua";
import { clientIp, isAdminWhitelisted, rateLimitLogin } from "./auth";
import { errorPage, json } from "./pages";
import { hmacHex, sha256Hex, safeEqual } from "./crypto";
import { isTurnstileEnabled, getTurnstileInfo, verifyTurnstileToken } from "./public";
import { createStorageProvider, type StorageProvider } from "./storage";

let _storagePromise: Promise<StorageProvider> | null = null;
async function storage(env: Env): Promise<StorageProvider> {
  if (!_storagePromise) {
    const s = await getSettings(env);
    _storagePromise = createStorageProvider(env, s);
  }
  return _storagePromise;
}

const TOKEN_TTL_MS = 24 * 3600_000;

/** 常数时间校验密码（与 public.ts 的 verifyPassword 同算法） */
async function verifyPassword(stored: string, password: string): Promise<boolean> {
  const i = stored.indexOf(":");
  if (i < 0) return false;
  const salt = stored.slice(0, i);
  const want = stored.slice(i + 1);
  const got = await sha256Hex(salt + ":" + password);
  return safeEqual(want, got);
}

/** 颁发文件夹分享浏览/下载令牌：`${exp}.${HMAC(admin, "f:"+token+":"+exp)}` */
async function issueFolderToken(env: Env, token: string): Promise<string> {
  const exp = Date.now() + TOKEN_TTL_MS;
  const sig = await hmacHex(env.admin, `f:${token}:${exp}`);
  return `${exp}.${sig}`;
}

/** 校验令牌（query string 中的 ?t=） */
async function verifyFolderToken(env: Env, token: string, query: string): Promise<boolean> {
  const t = new URLSearchParams(query).get("t");
  if (!t) return false;
  const i = t.indexOf(".");
  if (i < 0) return false;
  const exp = Number(t.slice(0, i));
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  const want = await hmacHex(env.admin, `f:${token}:${exp}`);
  return safeEqual(t.slice(i + 1), want);
}

/** 读文件夹分享记录（不存在返回 null） */
async function getFolderShare(env: Env, token: string): Promise<FolderShareRow | null> {
  return await env.db.prepare(
    `SELECT id, prefix, title, created_at, expires_at, max_downloads, download_count, revoked, password_hash, password_cipher
     FROM folder_shares WHERE id = ?1`
  )
    .bind(token)
    .first<FolderShareRow>();
}

/** 状态机：revoked / expired / maxed / ok */
function folderStatus(row: FolderShareRow): "ok" | "gone" | "expired" | "maxed" {
  if (row.revoked) return "gone";
  if (row.expires_at && row.expires_at < Date.now()) return "expired";
  if (row.max_downloads && row.download_count >= row.max_downloads) return "maxed";
  return "ok";
}

/** 路径标准化：去前导 /、消解 . / ..，防止路径穿越出分享前缀 */
function normSubPath(p: string): string {
  let s = (p || "").replace(/\\/g, "/").replace(/\/+/g, "/");
  const segs: string[] = [];
  for (const seg of s.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") { segs.pop(); continue; }
    segs.push(seg);
  }
  return segs.join("/"); // 空串 = 根
}

/** 访客可读的目录名（面包屑用） */
function displayTitle(row: FolderShareRow): string {
  if (row.title) return row.title;
  const prefix = row.prefix.replace(/\/+$/, "");
  if (!prefix) return "Root";
  return prefix.split("/").pop() || prefix;
}

/* ═══════════════ GET /f/:token/info ═══════════════ */
export async function handleFolderInfo(req: Request, env: Env, token: string): Promise<Response> {
  const row = await getFolderShare(env, token);
  if (!row) return json({ error: "not_found" }, { status: 404 });
  const settings = await getSettings(env);
  const ip = clientIp(req);
  const isWhitelisted = isAdminWhitelisted(ip, settings.adminIps);
  const quotaExceeded =
    !isWhitelisted && settings.trafficLimitBytes > 0 && settings.trafficUsedBytes >= settings.trafficLimitBytes;

  const enabled = await isTurnstileEnabled(env, settings);
  let needsTurnstile = false;
  let visitCount = 0;
  let sitekey: string | null = null;
  if (enabled) {
    const { sitekey: sk, mode } = getTurnstileInfo(env, settings);
    sitekey = sk;
    if (mode === "on_share" || mode === "both") {
      const day = new Date().toISOString().slice(0, 10);
      const upsert = env.db.prepare(
        `INSERT INTO turnstile_visits(ip, day, count) VALUES(?1, ?2, 1)
         ON CONFLICT(ip, day) DO UPDATE SET count = count + 1`
      );
      await upsert.bind(ip, day).run();
      const r = await env.db.prepare("SELECT count FROM turnstile_visits WHERE ip = ?1 AND day = ?2").bind(ip, day).first<{ count: number }>();
      visitCount = r?.count ?? 1;
      needsTurnstile = visitCount > settings.turnstileThreshold;
    }
  }

  return json({
    status: folderStatus(row),
    title: displayTitle(row),
    prefix: row.prefix,
    downloads: row.download_count,
    created_at: row.created_at,
    expires_at: row.expires_at,
    max_downloads: row.max_downloads,
    needs_password: !!row.password_hash,
    quota_exceeded: quotaExceeded,
    site_title: settings.siteTitle,
    turnstile: {
      enabled,
      sitekey,
      mode: settings.turnstileMode,
      threshold: settings.turnstileThreshold,
      needs_now: needsTurnstile,
      visit_count: visitCount,
    },
  });
}

/* ═══════════════ POST /f/:token/verify ═══════════════ */
export async function handleFolderVerify(req: Request, env: Env, token: string): Promise<Response> {
  const row = await getFolderShare(env, token);
  if (!row) return json({ error: "not_found" }, { status: 404 });
  let body: { password?: string; turnstile?: string } = {};
  try { body = await req.json(); } catch {}

  const settings = await getSettings(env);
  const ip = clientIp(req);
  const turnstileOn = await isTurnstileEnabled(env, settings) && settings.turnstileMode === "both";
  if (turnstileOn) {
    const pass = await verifyTurnstileToken(env, settings, String(body.turnstile ?? ""), ip);
    if (!pass) return json({ error: "turnstile_failed" }, { status: 403 });
  }

  if (!row.password_hash) {
    // 无密码分享：直接给浏览地址（令牌仍由下载端点按需校验）
    const ticket = await issueFolderToken(env, token);
    return json({ ok: true, url: `/f/${token}/browse?t=${ticket}` });
  }

  if (!rateLimitLogin(`fp:${ip}:${token}`, 10, 60_000) || !rateLimitLogin(`fip:${ip}`, 30, 60_000))
    return json({ error: "too_many_attempts" }, { status: 429 });
  if (!(await verifyPassword(row.password_hash, String(body.password ?? ""))))
    return json({ error: "bad_password" }, { status: 401 });

  const ticket = await issueFolderToken(env, token);
  return json({ ok: true, url: `/f/${token}/browse?t=${ticket}` });
}

/* ═══════════════ GET /f/:token/list?path=&t= ═══════════════ */
export async function handleFolderList(req: Request, env: Env, token: string): Promise<Response> {
  const row = await getFolderShare(env, token);
  if (!row) return json({ error: "not_found" }, { status: 404 });
  const status = folderStatus(row);
  if (status !== "ok") return json({ error: status }, { status: 410 });

  // 需要密码时必须带有效令牌
  if (row.password_hash && !(await verifyFolderToken(env, token, new URL(req.url).search))) {
    return json({ error: "password_required" }, { status: 401 });
  }

  const sub = normSubPath(new URL(req.url).searchParams.get("path") || "");
  const fullPrefix = sub ? `${row.prefix}${sub}/` : row.prefix;

  try {
    const st = await storage(env);
    const result = await st.list({ prefix: fullPrefix, limit: 200 });
    // 去掉 fullPrefix 前缀，得到访客相对名
    const entries = result.entries
      .filter((e) => e.key !== fullPrefix) // 去掉目录自身占位
      .map((e) => ({
        name: e.isDir ? e.name.replace(/\/$/, "") : e.name,
        size: e.size,
        isDir: e.isDir,
      }));
    // 目录在前，名称排序
    entries.sort((a, b) => (a.isDir !== b.isDir ? (a.isDir ? -1 : 1) : a.name.localeCompare(b.name)));

    // 面包屑
    const segs = sub ? sub.split("/") : [];
    const crumbs: { name: string; path: string }[] = [{ name: displayTitle(row), path: "" }];
    let acc = "";
    for (const s of segs) {
      acc += acc ? "/" + s : s;
      crumbs.push({ name: s, path: acc });
    }

    return json({
      ok: true,
      path: sub,
      crumbs,
      entries,
      truncated: result.truncated,
    });
  } catch (e: any) {
    return json({ ok: false, error: "list_failed", detail: String(e?.message ?? e) }, { status: 500 });
  }
}

/* ═══════════════ GET /f/:token/download?key=&t= ═══════════════ */
export async function handleFolderDownload(
  req: Request,
  env: Env,
  ctx: ExecutionContext,
  token: string
): Promise<Response> {
  const ip = clientIp(req);
  const ua = req.headers.get("user-agent") ?? "";
  const country = req.headers.get("cf-ipcountry") ?? "";
  const settings = await getSettings(env);

  const [ban, row] = await Promise.all([
    env.db.prepare("SELECT reason, expires_at FROM banned_ips WHERE ip = ?1").bind(ip)
      .first<{ reason: string | null; expires_at: number | null }>(),
    getFolderShare(env, token),
  ]);

  if (ban) {
    if (ban.expires_at && ban.expires_at < Date.now()) {
      env.db.prepare("DELETE FROM banned_ips WHERE ip = ?1").bind(ip).run().catch(() => {});
    } else {
      return errorPage(req, 403, { zh: "访问已被封禁", en: "Access Banned" },
        { zh: ban.reason || "该 IP 已被暂时封禁。", en: ban.reason || "This IP has been banned." });
    }
  }

  if (!row) return errorPage(req, 404, { zh: "链接不存在", en: "Link Not Found" },
    { zh: "该分享链接无效，或已被管理员删除。", en: "This share link is invalid or has been removed." });
  if (row.revoked) return errorPage(req, 410, { zh: "链接已失效", en: "Link Revoked" },
    { zh: "该分享已被管理员撤销。", en: "This share has been revoked." });
  if (row.expires_at && row.expires_at < Date.now()) return errorPage(req, 410, { zh: "链接已过期", en: "Link Expired" },
    { zh: "该分享已超过有效期。", en: "This share has expired." });
  if (row.max_downloads && row.download_count >= row.max_downloads) return errorPage(req, 410, { zh: "下载次数已达上限", en: "Download Limit Reached" },
    { zh: `该资源允许下载 ${row.max_downloads} 次，名额已用完。`, en: `Download limit (${row.max_downloads}) reached.` });

  // 路径穿越防护：key 必须落在分享前缀内
  const url = new URL(req.url);
  const rawKey = (url.searchParams.get("key") || "").replace(/^\//, "");
  const safeKey = normSubPath(rawKey);
  const fullKey = row.prefix + safeKey;
  if (!safeKey || !fullKey.startsWith(row.prefix) || fullKey.length <= row.prefix.length) {
    return errorPage(req, 400, { zh: "无效的文件路径", en: "Invalid File Path" },
      { zh: "请求的文件不在分享范围内。", en: "The requested file is outside the shared folder." });
  }

  // 密码门禁
  if (row.password_hash && !(await verifyFolderToken(env, token, url.search))) {
    return errorPage(req, 403, { zh: "需要访问密码", en: "Password Required" },
      { zh: "该分享受密码保护。", en: "This share is password-protected." });
  }

  // 原子扣减下载次数
  if (row.max_downloads) {
    const r = await env.db.prepare(
      `UPDATE folder_shares SET download_count = download_count + 1 WHERE id = ?1 AND download_count < ?2`
    ).bind(token, row.max_downloads).run();
    if ((r.meta.changes ?? 0) === 0)
      return errorPage(req, 410, { zh: "下载次数已达上限", en: "Download Limit Reached" },
        { zh: "名额已用完。", en: "Quota used up." });
  }

  // 流量限额
  {
    const whitelisted = isAdminWhitelisted(ip, settings.adminIps);
    if (!whitelisted && settings.trafficLimitBytes > 0 && settings.trafficUsedBytes >= settings.trafficLimitBytes) {
      return errorPage(req, 503, { zh: "下载已暂停", en: "Downloads Paused" },
        { zh: "本月流量已达预设限额。", en: "Monthly traffic quota reached." },
        { siteTitle: settings.siteTitle });
    }
  }

  // 单 IP 重复下载检测
  {
    const whitelisted = isAdminWhitelisted(ip, settings.adminIps);
    if (!whitelisted && settings.maxDownloadsPerIp > 0) {
      const since = settings.countWindowHours > 0 ? Date.now() - settings.countWindowHours * 3600_000 : 0;
      const { c } = (await env.db.prepare(
        "SELECT COUNT(*) AS c FROM download_logs WHERE share_id = ?1 AND ip = ?2 AND created_at > ?3"
      ).bind(token, ip, since).first<{ c: number }>()) ?? { c: 0 };
      if (c >= settings.maxDownloadsPerIp) {
        if (settings.autoBan) {
          const expiresAt = settings.banHours > 0 ? Date.now() + settings.banHours * 3600_000 : null;
          await env.db.prepare(
            `INSERT INTO banned_ips(ip, reason, banned_at, expires_at) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, banned_at = excluded.banned_at, expires_at = excluded.expires_at`
          ).bind(ip, `重复下载文件夹分享「${displayTitle(row)}」超过 ${settings.maxDownloadsPerIp} 次`, Date.now(), expiresAt).run();
        }
        return errorPage(req, 403, { zh: "重复下载被拦截", en: "Duplicate Download Blocked" },
          { zh: `同一 IP 在统计窗口内下载此资源的次数已达上限（${settings.maxDownloadsPerIp} 次）。`,
            en: `This IP has reached the download limit (${settings.maxDownloadsPerIp}).` },
          { siteTitle: settings.siteTitle });
      }
    }
  }

  // 流式输出文件
  let obj;
  try {
    const st = await storage(env);
    obj = await st.get(fullKey);
  } catch {
    return errorPage(req, 502, { zh: "存储服务错误", en: "Storage Error" },
      { zh: "无法从存储后端读取文件。", en: "Cannot read file from storage." });
  }
  if (!obj) return errorPage(req, 404, { zh: "文件不存在", en: "File Not Found" },
    { zh: "文件可能已被删除。", en: "File may have been deleted." });

  const displayName = safeKey.split("/").pop() || fullKey;
  const headers = new Headers();
  headers.set("content-type", obj.contentType);
  headers.set("etag", obj.etag);
  headers.set("accept-ranges", "bytes");
  headers.set("cache-control", "no-store");
  headers.set("content-disposition", `attachment; filename*=UTF-8''${encodeURIComponent(displayName)}`);
  const { addSecurityHeaders } = await import("./pages");
  addSecurityHeaders(headers, { isDownload: true });
  headers.set("content-length", String(obj.size));

  const bytes = obj.size;
  ctx.waitUntil(
    (async () => {
      const { browser, os } = parseUA(ua);
      await env.db.prepare(
        `INSERT INTO download_logs(share_id, file_id, file_name, ip, ua, browser, os, country, bytes, created_at)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
      )
        // share_id 存文件夹分享 token；file_id 存对象 key（目录分享无固定 file_id）
        .bind(token, fullKey, displayName, ip, ua.slice(0, 500), browser, os, country, bytes, Date.now())
        .run();
      await addTraffic(env, bytes);
    })()
  );

  return new Response(obj.body, { status: 200, headers });
}
