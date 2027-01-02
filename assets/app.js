/* 投资执行档案 · 前端交互脚本（支持本地免密版 + 在线 WebCrypto 加密版） */
(function () {
  "use strict";

  const SS_PASS = "pf_vault_pass_v1";
  const LS_PASS = "pf_vault_pass_keep_v1";
  const SS_DK = "pf_vault_dk_v1";

  const b64ToBytes = (b64) => {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };
  const bytesToB64 = (bytes) => {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  };
  const concatBytes = (...arrs) => {
    const len = arrs.reduce((s, a) => s + a.length, 0);
    const out = new Uint8Array(len);
    let off = 0;
    for (const a of arrs) { out.set(a, off); off += a.length; }
    return out;
  };

  async function deriveRawKey(pass, saltBytes, iter) {
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations: iter },
      base,
      512
    );
    return new Uint8Array(bits);
  }

  async function decryptWithRawKey(vault, dkBytes) {
    const salt = b64ToBytes(vault.salt);
    const iv = b64ToBytes(vault.iv);
    const mac = b64ToBytes(vault.mac);
    const ct = b64ToBytes(vault.ct);
    const encKey = await crypto.subtle.importKey("raw", dkBytes.slice(0, 32), { name: "AES-CBC" }, false, ["decrypt"]);
    const macKey = await crypto.subtle.importKey("raw", dkBytes.slice(32, 64), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("HMAC", macKey, mac, concatBytes(salt, iv, ct));
    if (!ok) throw new Error("BAD_MAC");
    const plain = await crypto.subtle.decrypt({ name: "AES-CBC", iv }, encKey, ct);
    return JSON.parse(new TextDecoder().decode(plain));
  }

  async function unlockVault(vault, pass, remember) {
    const salt = b64ToBytes(vault.salt);
    const dk = await deriveRawKey(pass, salt, vault.iter);
    const data = await decryptWithRawKey(vault, dk);
    try {
      sessionStorage.setItem(SS_PASS, pass);
      sessionStorage.setItem(SS_DK, JSON.stringify({ salt: vault.salt, dk: bytesToB64(dk) }));
      if (remember) localStorage.setItem(LS_PASS, pass);
      else localStorage.removeItem(LS_PASS);
    } catch (_) {}
    return data;
  }

  function injectLockButton() {
    const nav = document.querySelector(".site-nav");
    if (!nav || document.getElementById("vault-lock-btn")) return;
    const btn = document.createElement("button");
    btn.id = "vault-lock-btn";
    btn.className = "nav-lock-btn";
    btn.type = "button";
    btn.textContent = "锁定";
    btn.title = "清除本机解锁状态并返回口令锁屏";
    btn.addEventListener("click", () => {
      try {
        sessionStorage.removeItem(SS_PASS);
        sessionStorage.removeItem(SS_DK);
        sessionStorage.removeItem("pf_live_cache_v1");
        localStorage.removeItem(LS_PASS);
      } catch (_) {}
      location.reload();
    });
    nav.appendChild(btn);
  }

  async function initEncrypted(vault) {
    // 1) 优先用同会话派生密钥高速免重算解锁（跨 5 页切换 <5ms）
    if (window.crypto && window.crypto.subtle) {
      try {
        const cached = JSON.parse(sessionStorage.getItem(SS_DK) || "null");
        if (cached && cached.salt === vault.salt && cached.dk) {
          const data = await decryptWithRawKey(vault, b64ToBytes(cached.dk));
          document.body.classList.remove("locked");
          injectLockButton();
          bootApp(data);
          return;
        }
      } catch (_) {}

      // 2) 若跨日重加密（salt 更新）或重新打开浏览器，用已记住的口令静默重解
      try {
        const savedPass = sessionStorage.getItem(SS_PASS) || localStorage.getItem(LS_PASS);
        if (savedPass) {
          const keep = !!localStorage.getItem(LS_PASS);
          const data = await unlockVault(vault, savedPass, keep);
          document.body.classList.remove("locked");
          injectLockButton();
          bootApp(data);
          return;
        }
      } catch (_) {
        try { sessionStorage.removeItem(SS_PASS); localStorage.removeItem(LS_PASS); } catch (__) {}
      }
    }

    // 3) 渲染暗色口令锁屏
    const gate = document.createElement("div");
    gate.className = "vault-gate";
    gate.id = "vault-gate";
    const noSubtle = !(window.crypto && window.crypto.subtle);
    gate.innerHTML = `
      <form class="vault-card" id="vault-form" autocomplete="off">
        <div class="vault-brand">
          <div class="brand-mark">执</div>
          <div class="brand-text">
            <div class="brand-title">投资执行档案</div>
            <div class="brand-sub">ENCRYPTED VAULT · FIELD NOTES</div>
          </div>
        </div>
        <h1 class="vault-title">请输入访问口令</h1>
        <p class="vault-sub">所有持仓、成本与 Sell Put 数据均以 AES-256 加密存储，仅在当前浏览器本地解密渲染。</p>
        <input class="vault-input" id="vault-pw" type="password" placeholder="输入私人访问口令…" autofocus ${noSubtle ? "disabled" : ""}>
        <div class="vault-row">
          <label><input type="checkbox" id="vault-keep"> 本机记住口令（公共电脑勿勾）</label>
        </div>
        <button class="vault-submit" id="vault-btn" type="submit" ${noSubtle ? "disabled" : ""}>解锁档案</button>
        <div class="vault-err" id="vault-err">${noSubtle ? "安全上下文受限：请通过 HTTPS（GitHub Pages）或 localhost 访问加密版；本机直接双击请打开 site/index.html。" : ""}</div>
        <div class="vault-foot">
          <span>AES-256-CBC + HMAC-SHA256</span>
          <span>SYNC ${vault.updated || ""}</span>
        </div>
      </form>`;
    document.body.appendChild(gate);

    const form = document.getElementById("vault-form");
    const pwEl = document.getElementById("vault-pw");
    const keepEl = document.getElementById("vault-keep");
    const btnEl = document.getElementById("vault-btn");
    const errEl = document.getElementById("vault-err");
    if (pwEl && !noSubtle) pwEl.focus();

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (noSubtle) return;
      const pw = (pwEl.value || "").trim();
      if (!pw) { errEl.textContent = "请输入访问口令"; pwEl.focus(); return; }
      btnEl.disabled = true;
      btnEl.textContent = "本地解密中…";
      errEl.textContent = "";
      try {
        const data = await unlockVault(vault, pw, keepEl.checked);
        gate.remove();
        document.body.classList.remove("locked");
        injectLockButton();
        bootApp(data);
      } catch (_) {
        errEl.textContent = "口令错误或密文校验失败，请重试";
        btnEl.disabled = false;
        btnEl.textContent = "解锁档案";
        pwEl.select();
      }
    });
  }

  if (window.PORTFOLIO_DATA) {
    bootApp(window.PORTFOLIO_DATA);
  } else if (window.PORTFOLIO_VAULT) {
    initEncrypted(window.PORTFOLIO_VAULT);
  }

  function bootApp(D) {
  if (!D) return;

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // ---------------- 格式化工具 ----------------
  const esc = (s) => String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const fmtMoney = (v, ccy = "USD", sign = false) => {
    if (v == null || isNaN(v)) return "—";
    const sym = ccy === "JPY" ? "¥" : "$";
    const abs = Math.abs(v);
    const str = abs >= 1000 ? Math.round(abs).toLocaleString("en-US") : (abs % 1 === 0 ? abs.toFixed(0) : abs.toFixed(2));
    const pfx = v < 0 ? "-" : (sign && v > 0 ? "+" : "");
    return pfx + sym + str;
  };
  const fmtPx = (v, ccy = "USD") => {
    if (v == null || isNaN(v)) return "—";
    const sym = ccy === "JPY" ? "¥" : "$";
    return sym + (Math.abs(v) >= 1000 ? v.toFixed(1) : v.toFixed(2));
  };
  const fmtPct = (v, sign = true) => {
    if (v == null || isNaN(v)) return "—";
    const p = (v * 100).toFixed(1) + "%";
    return sign && v > 0 ? "+" + p : p;
  };
  const clsSign = (v) => (v == null || v === 0 ? "muted" : (v > 0 ? "pos" : "neg"));
  const dayChgHtml = (v) => (v == null || isNaN(v) ? "" : `<span class="day-chg ${clsSign(v)}">${fmtPct(v)}</span>`);

  function statusBadge(st) {
    if (!st) return "";
    let cls = "";
    if (st.includes("已达标") || st.includes("虚值安全") || st.includes("✓") || st.includes("盈利")) cls = "green";
    else if (st.includes("深实值") || st.includes("减仓") || st.includes("实值") || st.includes("背离")) cls = "red";
    else if (st.includes("接近") || st.includes("贴近") || st.includes("欠配") || st.includes("买价")) cls = "brass";
    return `<span class="badge ${cls}">${esc(st)}</span>`;
  }
  function rsiBadge(rsi) {
    if (rsi == null) return "";
    const cls = rsi <= 30 ? "green" : (rsi >= 70 ? "red" : "");
    const tag = rsi <= 30 ? "超卖" : (rsi >= 70 ? "超买" : "");
    return `<span class="badge ${cls}">RSI ${rsi.toFixed(1)}${tag ? " " + tag : ""}</span>`;
  }
  function macdBadge(label, txt) {
    if (!txt || txt === "—") return "";
    const cls = txt.includes("背离") || txt.includes("空头") || txt.includes("死叉") ? "red"
      : (txt.includes("金叉") || txt.includes("多头增强") || txt.includes("零上多头") ? "green" : "brass");
    return `<span class="badge ${cls}">${label} ${esc(txt)}</span>`;
  }

  // ---------------- 复制 + Toast ----------------
  let toastTimer = null;
  function showToast(msg) {
    let el = $("#toast");
    if (!el) {
      el = document.createElement("div");
      el.id = "toast";
      el.className = "toast";
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2000);
  }
  function copyText(text, btn, customMsg) {
    const done = () => {
      const preview = text.length > 80 ? text.slice(0, 80) + "…" : text;
      showToast(customMsg || ("已复制：" + preview));
      if (btn) {
        const old = btn.textContent;
        btn.textContent = "已复制 ✓";
        btn.classList.add("copied");
        setTimeout(() => { btn.textContent = old; btn.classList.remove("copied"); }, 1500);
      }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }
  function fallbackCopy(text, cb) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_) {}
    document.body.removeChild(ta);
    cb();
  }

  // ---------------- 通用页脚元数据 ----------------
  function updateFooterMeta() {
    const footMeta = $("#footer-meta");
    if (!footMeta) return;
    const livePart = D.meta.live_at ? ` ｜ 实时报价 ${D.meta.live_at}` : "";
    footMeta.textContent = `数据源：${D.meta.workbook} ｜ 生成于 ${D.meta.generated_at}${livePart} ｜ USD/JPY ${D.meta.fx}`;
  }
  updateFooterMeta();

  // ---------------- 详情弹窗（标的） ----------------
  const targetMap = new Map(D.targets.map((t) => [t.id, t]));
  let activeModalTargetId = null;
  function openTargetModal(id) {
    const t = targetMap.get(id);
    if (!t) return;
    activeModalTargetId = id;
    let bd = $("#detail-modal");
    if (!bd) {
      bd = document.createElement("div");
      bd.id = "detail-modal";
      bd.className = "modal-backdrop";
      bd.innerHTML = `<div class="modal-dialog" role="dialog" aria-modal="true"></div>`;
      bd.addEventListener("click", (e) => { if (e.target === bd) { bd.classList.remove("open"); activeModalTargetId = null; } });
      document.body.appendChild(bd);
    }
    const dlg = $(".modal-dialog", bd);
    const ccy = t.currency;
    const legsHtml = (t.plan && t.plan.orders.length) ? t.plan.orders.map((o) => `
      <tr>
        <td><span class="badge ${o.side === "BUY" ? "green" : "brass"}">${esc(o.label)}</span></td>
        <td class="num">${fmtPx(o.price, ccy)}</td>
        <td class="num">${o.qty != null ? o.qty + " 股" : "按仓位"}</td>
        <td class="num ${clsSign(o.dist)}">${fmtPct(o.dist)}</td>
        <td><button class="btn" data-copy="${esc(o.cmd)}">复制</button></td>
      </tr>`).join("") : `<tr><td colspan="5" class="muted">暂无挂单指令</td></tr>`;

    dlg.innerHTML = `
      <div class="modal-head">
        <div>
          <div class="eyebrow">${esc(t.group_label)} · ${esc(t.model || "斐波那契")}</div>
          <h2 class="modal-title">${esc(t.ticker)} <span class="brass-txt" style="font-family:var(--mono);font-size:20px;margin-left:8px">${fmtPx(t.px, ccy)}</span>${dayChgHtml(t.day_chg)}</h2>
          <div class="badges" style="margin-top:8px">
            ${statusBadge(t.status)}
            ${t.flags.map((f) => `<span class="badge brass">${esc(f)}</span>`).join("")}
            ${rsiBadge(t.rsi14)}
            ${macdBadge("日", t.daily_macd)}
            ${macdBadge("周", t.weekly_macd)}
          </div>
        </div>
        <button class="btn" id="modal-close">关闭 ✕</button>
      </div>
      <div class="ladder" style="margin-bottom:14px">
        <div class="ladder-cell"><span class="l-k">前高锚点 (${esc(t.anchor_date || "—")})</span><span class="l-v">${fmtPx(t.anchor, ccy)}</span></div>
        <div class="ladder-cell"><span class="l-k">目标卖价① / ②</span><span class="l-v">${fmtPx(t.t1, ccy)} / ${fmtPx(t.t2, ccy)}</span></div>
        <div class="ladder-cell"><span class="l-k">宽松卖价</span><span class="l-v">${fmtPx(t.t_relax, ccy)}</span></div>
        <div class="ladder-cell"><span class="l-k">买入① / ② / ③</span><span class="l-v">${t.b1 ? `${fmtPx(t.b1, ccy)} / ${fmtPx(t.b2, ccy)} / ${fmtPx(t.b3, ccy)}` : "—"}</span></div>
        <div class="ladder-cell"><span class="l-k">当前持仓 / 成本</span><span class="l-v">${t.shares ? `${t.shares} 股 @ ${fmtPx(t.cost, ccy)}` : "0 股"}</span></div>
        <div class="ladder-cell"><span class="l-k">市值 / 浮盈亏</span><span class="l-v ${clsSign(t.pnl)}">${t.mv ? fmtMoney(t.mv, ccy) : "—"} ${t.pnl != null ? `(${fmtMoney(t.pnl, ccy, true)} / ${fmtPct(t.pnl_pct)})` : ""}</span></div>
      </div>
      ${t.plan && t.plan.summary_cmd ? `<div class="cmd-box" style="margin-bottom:12px">${esc(t.plan.summary_cmd)}</div>` : ""}
      <div class="table-wrap" style="margin-bottom:14px">
        <table class="data-table">
          <thead><tr><th>档位</th><th class="num">挂单价</th><th class="num">股数</th><th class="num">距现价</th><th>指令</th></tr></thead>
          <tbody>${legsHtml}</tbody>
        </table>
      </div>
      ${t.plan && t.plan.reason ? `<div class="doc-note"><strong>执行逻辑：</strong>${esc(t.plan.reason)}</div>` : ""}
      ${t.rhythm ? `<div class="doc-note"><strong>节奏提示：</strong>${esc(t.rhythm)}</div>` : ""}
      ${t.note ? `<p class="muted" style="font-size:13px;margin:10px 0 0"><strong>备注：</strong>${esc(t.note)}</p>` : ""}
    `;
    $("#modal-close", dlg).addEventListener("click", () => { bd.classList.remove("open"); activeModalTargetId = null; });
    bd.classList.add("open");
  }

  document.addEventListener("click", (e) => {
    const cbtn = e.target.closest("[data-copy]");
    if (cbtn) {
      e.stopPropagation();
      copyText(cbtn.getAttribute("data-copy"), cbtn);
      return;
    }
    const dbtn = e.target.closest("[data-detail]");
    if (dbtn) {
      openTargetModal(dbtn.getAttribute("data-detail"));
      return;
    }
    const hbtn = e.target.closest("[data-href]");
    if (hbtn) {
      window.location.href = hbtn.getAttribute("data-href");
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      const bd = $("#detail-modal");
      if (bd) { bd.classList.remove("open"); activeModalTargetId = null; }
      const cbd = $("#quote-cfg-modal");
      if (cbd) cbd.classList.remove("open");
    }
  });

  // ---------------- 实时行情引擎（每 60 秒自动刷新 + 前端重算） ----------------
  const LS_QUOTE_API = "pf_quote_api_v1";
  const LS_LIVE_AUTO = "pf_live_auto_v1";
  const SS_LIVE_CACHE = "pf_live_cache_v1";
  const LIVE_INTERVAL_MS = 60 * 1000;
  const SYM_RE = /^[A-Z0-9.\-=^]{1,22}$/;
  let activeRedraw = null;
  let liveTimer = null;
  let liveBusy = false;
  let lastLiveMs = 0;

  function normalizeApiUrl(raw) {
    const val = String(raw || "").trim().replace(/\/(quotes|health)\/?$/i, "").replace(/\/+$/, "");
    return /^https?:\/\//i.test(val) ? val : "";
  }
  function getLocalApiOverride() {
    try { return normalizeApiUrl(localStorage.getItem(LS_QUOTE_API)); } catch (_) { return ""; }
  }
  function getQuoteApi() {
    return getLocalApiOverride() || normalizeApiUrl(D.meta && D.meta.quote_api);
  }
  function isAutoEnabled() {
    try {
      const v = localStorage.getItem(LS_LIVE_AUTO);
      if (v === "0") return false;
      if (v === "1") return true;
    } catch (_) {}
    return !!getQuoteApi();
  }
  function setAutoEnabled(flag) {
    try { localStorage.setItem(LS_LIVE_AUTO, flag ? "1" : "0"); } catch (_) {}
  }
  function fmtClock(ms) {
    const d = new Date(ms || Date.now());
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
  function collectQuoteSymbols() {
    const set = new Set(["JPY=X"]);
    const add = (s) => {
      const u = String(s || "").trim().toUpperCase();
      if (SYM_RE.test(u)) set.add(u);
    };
    (D.portfolio && D.portfolio.items || []).forEach((x) => add(x.ticker));
    (D.targets || []).forEach((t) => add(t.ticker));
    (D.options && D.options.items || []).forEach((o) => {
      add(o.ticker);
      if (o.occ) add(o.occ);
    });
    (D.calls && D.calls.items || []).forEach((c) => {
      add(c.ticker);
      if (c.occ) add(c.occ);
    });
    return Array.from(set);
  }

  function applyLiveQuotes(quotes, updatedMs) {
    if (!quotes || typeof quotes !== "object") return 0;
    let touched = 0;
    const fxQ = quotes["JPY=X"];
    if (fxQ && fxQ.px > 0) {
      const newFx = Math.round(fxQ.px * 100) / 100;
      D.meta.fx = newFx;
      D.portfolio.fx = newFx;
      touched++;
    }
    const fx = D.portfolio.fx || D.meta.fx || 160;
    const totalAsset = D.portfolio.total_asset || D.meta.total_asset || 50000;

    // 1) 重算目标配置持仓与纪律汇总
    const byP = new Map();
    let totBought = 0, totMv = 0, totPnl = 0, totTrim = 0;
    let owCnt = 0, uwCnt = 0, onCnt = 0;
    for (const x of (D.portfolio.items || [])) {
      const q = quotes[x.ticker.toUpperCase()];
      const isJpy = x.currency === "JPY";
      if (q && q.px > 0) {
        x.px = isJpy ? Math.round(q.px * 10) / 10 : Math.round(q.px * 100) / 100;
        if (q.chg != null) x.day_chg = q.chg;
        touched++;
      }
      x.target_usd = Math.round(x.target_w * totalAsset * 100) / 100;
      x.bought_usd = (x.qty > 0 && x.cost != null)
        ? Math.round((isJpy ? (x.qty * x.cost / fx) : (x.qty * x.cost)) * 100) / 100 : 0;
      x.mv_usd = (x.qty > 0 && x.px != null)
        ? Math.round((isJpy ? (x.qty * x.px / fx) : (x.qty * x.px)) * 100) / 100 : 0;
      x.pnl_usd = (x.mv_usd || x.bought_usd) ? Math.round((x.mv_usd - x.bought_usd) * 100) / 100 : 0;
      x.pnl_pct = x.bought_usd > 0 ? Math.round((x.pnl_usd / x.bought_usd) * 10000) / 10000 : null;
      x.actual_w = totalAsset > 0 ? Math.round((x.mv_usd / totalAsset) * 10000) / 10000 : 0;
      x.dev = Math.round((x.actual_w - x.target_w) * 10000) / 10000;
      if (x.px && x.px > 0) {
        const lot = isJpy ? 100 : 1;
        const rawTgt = x.target_usd * (isJpy ? fx : 1) / x.px / lot;
        const tgtSh = rawTgt > 1e-9 ? Math.ceil(rawTgt - 1e-9) * lot : 0;
        x.adj_shares = Math.round(tgtSh - x.qty);
      } else {
        x.adj_shares = 0;
      }
      x.trim_usd = x.adj_shares < 0 ? Math.round(Math.max(0, x.mv_usd - x.target_usd) * 100) / 100 : 0;
      x.gap_usd = Math.round((x.target_usd - x.mv_usd) * 100) / 100;
      x.status = x.adj_shares < 0 ? "⚠ 减仓" : (x.adj_shares > 0 ? "欠配" : "✓ 达标");

      totBought += x.bought_usd;
      totMv += x.mv_usd;
      totPnl += x.pnl_usd;
      totTrim += x.trim_usd;
      if (x.adj_shares < 0) owCnt++;
      else if (x.adj_shares > 0) uwCnt++;
      else onCnt++;
      byP.set(x.ticker.toUpperCase(), x);
    }
    const ps = D.portfolio.summary;
    ps.bought_usd = Math.round(totBought * 100) / 100;
    ps.mv_usd = Math.round(totMv * 100) / 100;
    ps.pnl_usd = Math.round(totPnl * 100) / 100;
    ps.pnl_pct = totBought > 0 ? Math.round((totPnl / totBought) * 10000) / 10000 : 0;
    ps.invested_w = totalAsset > 0 ? Math.round((totMv / totalAsset) * 10000) / 10000 : 0;
    ps.cash_gap_usd = Math.round((totalAsset - totMv) * 100) / 100;
    ps.trim_usd = Math.round(totTrim * 100) / 100;
    ps.overweight_cnt = owCnt;
    ps.underweight_cnt = uwCnt;
    ps.on_target_cnt = onCnt;

    // 2) 重算全部买卖目标距离、状态、市值、盈亏与挂单距离
    let waveMv = 0, wavePnl = 0;
    for (const t of (D.targets || [])) {
      const symU = t.ticker.toUpperCase();
      const q = quotes[symU];
      const isJpy = t.currency === "JPY";
      if (q && q.px > 0) {
        t.px = isJpy ? Math.round(q.px * 10) / 10 : Math.round(q.px * 100) / 100;
        if (q.chg != null) t.day_chg = q.chg;
        touched++;
      }
      const px = t.px;
      if (px && px > 0) {
        t.chg1 = t.t1 != null ? Math.round((t.t1 / px - 1) * 10000) / 10000 : null;
        t.chg2 = t.t2 != null ? Math.round((t.t2 / px - 1) * 10000) / 10000 : null;
        t.chg_relax = t.t_relax != null ? Math.round((t.t_relax / px - 1) * 10000) / 10000 : null;
        t.b1_chg = t.b1 != null ? Math.round((t.b1 / px - 1) * 10000) / 10000 : null;
        t.b2_chg = t.b2 != null ? Math.round((t.b2 / px - 1) * 10000) / 10000 : null;
        t.b3_chg = t.b3 != null ? Math.round((t.b3 / px - 1) * 10000) / 10000 : null;
        if (t.group !== "buy") {
          const refT = (t.flags && t.flags.includes("已卖目标①") && t.t2) ? t.t2 : t.t1;
          if (refT) t.status = px >= refT ? "已达标" : (px >= refT * 0.95 ? "接近" : "等待");
        }
      }
      const pItem = byP.get(symU);
      if (pItem) t.adj_shares = pItem.adj_shares;
      if (t.group === "jp") {
        t.mv = (t.shares && px) ? Math.round(t.shares * px) : 0;
        t.mv_usd = pItem ? Math.round(pItem.mv_usd) : (t.mv ? Math.round(t.mv / fx) : 0);
        t.pnl = (t.shares && t.cost != null && px) ? Math.round((px - t.cost) * t.shares) : null;
        t.pnl_pct = pItem ? pItem.pnl_pct : ((t.cost && px) ? Math.round((px / t.cost - 1) * 10000) / 10000 : null);
      } else {
        t.mv = pItem ? Math.round(pItem.mv_usd) : ((t.shares && px) ? Math.round(t.shares * px) : 0);
        t.mv_usd = t.mv;
        t.pnl = pItem ? Math.round(pItem.pnl_usd) : ((t.shares && t.cost != null && px) ? Math.round((px - t.cost) * t.shares) : null);
        t.pnl_pct = pItem ? pItem.pnl_pct : ((t.cost && px) ? Math.round((px / t.cost - 1) * 10000) / 10000 : null);
      }
      if (t.plan && t.plan.orders && px > 0) {
        t.plan.orders.forEach((o) => {
          if (o.price) o.dist = Math.round((o.price / px - 1) * 10000) / 10000;
        });
        t.plan.primary_dist = (t.plan.orders.length && t.plan.orders[0].dist != null)
          ? Math.abs(t.plan.orders[0].dist) : null;
      }
      if (!byP.has(symU) && (t.shares || 0) > 0) {
        if (t.group === "sell" || t.group === "core") { waveMv += t.mv_usd || 0; wavePnl += t.pnl || 0; }
        else if (t.group === "jp") { waveMv += t.mv_usd || 0; }
      }
    }
    D.meta.wave_mv_usd = Math.round(waveMv);
    D.meta.wave_pnl_usd = Math.round(wavePnl);

    // 3) 同步首页精选卡片与信号简报
    for (const f of (D.featured || [])) {
      if (f.target_id) {
        const t = targetMap.get(f.target_id);
        if (t) {
          f.px = t.px;
          f.day_chg = t.day_chg;
          f.status = t.status;
          if (t.plan && t.plan.orders && t.plan.orders[0]) {
            f.dist = t.plan.orders[0].dist;
            f.abs_dist = f.dist != null ? Math.abs(f.dist) : 9.9;
          }
        }
      }
    }
    (D.featured || []).sort((a, b) => a.abs_dist - b.abs_dist);

    if (D.signals) {
      const toSig = (t) => ({
        id: t.id, ticker: t.ticker, group_label: t.group_label,
        px: t.px, day_chg: t.day_chg, currency: t.currency, status: t.status,
        rsi14: t.rsi14, daily_macd: t.daily_macd, weekly_macd: t.weekly_macd,
        t1: t.t1, chg1: t.chg1, rhythm: t.rhythm,
      });
      D.signals.reached = (D.targets || [])
        .filter((t) => (t.status === "已达标" || t.status === "接近") && t.group !== "buy")
        .map(toSig);
      ["oversold", "overbought", "divergence"].forEach((k) => {
        (D.signals[k] || []).forEach((s) => {
          const t = targetMap.get(s.id);
          if (t) { s.px = t.px; s.day_chg = t.day_chg; s.chg1 = t.chg1; s.status = t.status; }
        });
      });
    }

    // 4) 重算 Sell Put 正股现价、期权实时价（OCC 成交价或 BSM 估算）、盈亏、优先挂单价与风险状态
    const erfApprox = (x) => {
      const sgn = x < 0 ? -1 : 1;
      const a = Math.abs(x);
      const t = 1 / (1 + 0.3275911 * a);
      const y = 1 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-a * a);
      return sgn * y;
    };
    const normCdf = (x) => 0.5 * (1 + erfApprox(x / Math.SQRT2));
    const bsmPutJs = (S, K, T, r, sig) => {
      if (S <= 0 || K <= 0) return 0;
      if (T <= 0 || sig <= 0) return Math.max(0, K - S);
      const srt = sig * Math.sqrt(T);
      const d1 = (Math.log(S / K) + (r + 0.5 * sig * sig) * T) / srt;
      const d2 = d1 - srt;
      return Math.max(0, K * Math.exp(-r * T) * normCdf(-d2) - S * normCdf(-d1));
    };
    const bsmCallJs = (S, K, T, r, sig) => {
      if (S <= 0 || K <= 0) return 0;
      if (T <= 0 || sig <= 0) return Math.max(0, S - K);
      const srt = sig * Math.sqrt(T);
      const d1 = (Math.log(S / K) + (r + 0.5 * sig * sig) * T) / srt;
      const d2 = d1 - srt;
      return Math.max(0, S * normCdf(d1) - K * Math.exp(-r * T) * normCdf(d2));
    };
    const fmtOptPx = (v) => (v == null || isNaN(v)) ? "—" : (Math.abs(v) >= 100 ? v.toFixed(1) : v.toFixed(2));
    for (const o of (D.options && D.options.items || [])) {
      const sq = quotes[o.ticker.toUpperCase()];
      const oq = o.occ ? quotes[o.occ.toUpperCase()] : null;
      let optTouched = false;
      if (sq && sq.px > 0) {
        o.spot = Math.round(sq.px * 100) / 100;
        if (sq.chg != null) o.day_chg = sq.chg;
        optTouched = true;
      }
      const intrNow = o.spot > 0 ? Math.max(0, o.strike - o.spot) : 0;
      const freshOpt = !!(
        oq && oq.px > 0 && oq.px >= intrNow - 0.5
        && (!sq || !sq.ts || !oq.ts || (sq.ts - oq.ts) < 18 * 3600)
      );
      if (freshOpt) {
        o.mid = Math.round(oq.px * 100) / 100;
        o.bid_ask = `实时 ${o.mid.toFixed(2)}`;
        optTouched = true;
      } else if (sq && sq.px > 0 && o.iv > 0) {
        const years = Math.max(o.dte || 1, 1) / 365;
        o.mid = Math.round(bsmPutJs(o.spot, o.strike, years, 0.04, o.iv) * 100) / 100;
        o.bid_ask = `BSM实时 ${o.mid.toFixed(2)}`;
      }
      if (optTouched) {
        o.otm_pct = o.strike ? Math.round(((o.spot - o.strike) / o.strike) * 10000) / 10000 : null;
        o.intrinsic = Math.round(Math.max(0, o.strike - o.spot) * 100) / 100;
        if (o.mid != null) o.extrinsic = Math.round(Math.max(0, o.mid - o.intrinsic) * 100) / 100;
        if (o.spot > 0) {
          const sig = (o.iv && o.iv > 0) ? o.iv : 0.50;
          const dteVal = Math.max(o.dte || 1, 1);
          const horizon = dteVal >= 14 ? Math.min(Math.max(Math.floor(dteVal / 2), 14), 30) : Math.max(Math.floor(dteVal / 2), 1);
          const remDays = Math.max(dteVal - horizon, Math.min(dteVal, 7));
          const rawNs = o.spot * (1 + 0.55 * sig * Math.sqrt(horizon / 365));
          o.near_stock = rawNs >= 100 ? Math.round(rawNs * 10) / 10 : Math.round(rawNs * 100) / 100;
          const p1Raw = bsmPutJs(o.near_stock, o.strike, Math.max(remDays, 1) / 365, 0.04, sig);
          const cap1 = (o.mid && o.mid > 0) ? o.mid * 0.95 : p1Raw;
          o.close1 = Math.round(Math.max(0.05, Math.min(cap1, p1Raw)) * 100) / 100;
          const ref2 = Math.max(o.near_stock * 1.08, o.strike, o.t1 || 0);
          const p2Raw = bsmPutJs(ref2, o.strike, Math.max(remDays, 1) / 365, 0.04, sig);
          o.close2 = Math.round(Math.max(0.05, Math.min(o.close1, p2Raw)) * 100) / 100;
          if (o.open_prem != null && o.mid != null) {
            if (o.mid > o.open_prem) {
              o.priority = Math.round(Math.min(o.mid, Math.max(o.close1, o.open_prem)) * 100) / 100;
              o.prio_tag = o.close1 < o.open_prem ? "保本快走" : "反弹减亏";
            } else {
              const nearItm = (o.dte != null && o.dte <= 30 && o.otm_pct != null && o.otm_pct < 0);
              const floorPx = nearItm
                ? Math.round(o.open_prem * 0.7 * 100) / 100
                : (o.stop50 != null ? o.stop50 : Math.round(o.open_prem * 0.5 * 100) / 100);
              o.priority = Math.round(Math.min(o.mid, Math.max(o.close1, floorPx)) * 100) / 100;
              o.prio_tag = o.mid <= floorPx ? "已达标可平" : (nearItm ? "30%快走" : "50%止盈");
            }
          } else {
            o.priority = o.close1;
            o.prio_tag = "BSM参考";
          }
        }
        if (o.open_prem != null && o.mid != null) {
          o.pnl_usd = Math.round((o.open_prem - o.mid) * o.qty * 100);
        }
        if (o.open_prem != null && o.priority != null) {
          o.proj_pnl = Math.round((o.open_prem - o.priority) * o.qty * 100);
          const expShort = (o.expiry || "").replace(/-/g, "").slice(2);
          o.cmd = `BTC ${o.ticker} ${expShort} ${o.strike}P x${o.qty} @ ${fmtOptPx(o.priority)} GTC`;
        }
        if (o.t1 && o.spot > 0) o.t1_dist = Math.round((o.t1 / o.spot - 1) * 10000) / 10000;
        if (o.dte <= 0) o.status = "已到期";
        else if (o.otm_pct == null) o.status = "待核";
        else if (o.otm_pct >= 0.05) o.status = "虚值安全";
        else if (o.otm_pct >= -0.03) o.status = "贴近行权";
        else if (o.otm_pct >= -0.12) o.status = "实值承压";
        else o.status = "深实值";
        touched++;
      }
    }
    if (D.options && D.options.summary) {
      const os = D.options.summary;
      os.deep_itm = D.options.items.filter((x) => x.status === "深实值").length;
      os.itm = D.options.items.filter((x) => x.status === "实值承压" || x.status === "贴近行权").length;
      os.safe = D.options.items.filter((x) => x.status === "虚值安全").length;
      os.pnl_usd = Math.round(D.options.items.reduce((s, x) => s + (x.pnl_usd || 0), 0));
      os.proj_pnl_usd = Math.round(D.options.items.reduce((s, x) => s + (x.proj_pnl || 0), 0));
    }

    // 4.2) 重算 Buy Call 正股现价、期权实时价（OCC 或 BSM）、止盈/锁利价与浮盈亏
    for (const c of (D.calls && D.calls.items || [])) {
      const sq = quotes[c.ticker.toUpperCase()];
      const cq = c.occ ? quotes[c.occ.toUpperCase()] : null;
      let cTouched = false;
      if (sq && sq.px > 0) {
        c.spot = Math.round(sq.px * 100) / 100;
        if (sq.chg != null) c.day_chg = sq.chg;
        cTouched = true;
      }
      const intrNow = c.spot > 0 ? Math.max(0, c.spot - c.strike) : 0;
      const freshCall = !!(
        cq && cq.px > 0 && cq.px >= intrNow - 0.5
        && (!sq || !sq.ts || !cq.ts || (sq.ts - cq.ts) < 18 * 3600)
      );
      if (freshCall) {
        c.mid = Math.round(cq.px * 100) / 100;
        c.bid_ask = `实时 ${c.mid.toFixed(2)}`;
        cTouched = true;
      } else if (sq && sq.px > 0 && c.iv > 0) {
        const years = Math.max(c.dte || 1, 1) / 365;
        c.mid = Math.round(bsmCallJs(c.spot, c.strike, years, 0.04, c.iv) * 100) / 100;
        c.bid_ask = `BSM实时 ${c.mid.toFixed(2)}`;
      }
      if (cTouched) {
        c.itm_pct = c.strike ? Math.round(((c.spot - c.strike) / c.strike) * 10000) / 10000 : null;
        c.intrinsic = Math.round(Math.max(0, c.spot - c.strike) * 100) / 100;
        if (c.mid != null) c.extrinsic = Math.round(Math.max(0, c.mid - c.intrinsic) * 100) / 100;
        if (c.spot > 0) {
          const sig = (c.iv && c.iv > 0) ? c.iv : 0.60;
          const dteVal = Math.max(c.dte || 1, 1);
          const horizon = dteVal >= 6 ? Math.min(Math.max(Math.floor(dteVal / 2), 3), 21) : Math.max(Math.floor(dteVal / 2), 1);
          const remDays = Math.max(dteVal - horizon, Math.min(dteVal, 2));
          const rawNs = c.spot * (1 + 0.55 * sig * Math.sqrt(horizon / 365));
          c.near_stock = rawNs >= 100 ? Math.round(rawNs * 10) / 10 : Math.round(rawNs * 100) / 100;
          const pNear = bsmCallJs(c.near_stock, c.strike, Math.max(remDays, 1) / 365, 0.04, sig);
          c.target_sell = Math.round(Math.max(0.05, pNear, (c.mid || 0) * 1.05) * 100) / 100;
          if (c.cost && c.mid != null && c.mid >= c.cost * 2.0) {
            c.protect_px = Math.round(Math.max(c.cost * 1.5, c.mid * 0.78) * 100) / 100;
          } else if (c.cost) {
            c.protect_px = Math.round(Math.max(0.05, c.cost * 0.5) * 100) / 100;
          }
          c.priority = (c.cost != null && c.dte <= 14 && c.mid != null && c.mid >= c.cost * 2.0)
            ? c.protect_px : c.target_sell;
        }
        if (c.mid != null) c.mv_usd = Math.round(c.mid * c.qty * 100);
        if (c.cost != null && c.mid != null) {
          c.pnl_usd = Math.round((c.mid - c.cost) * c.qty * 100);
          c.pnl_pct = c.cost > 0 ? Math.round((c.mid / c.cost - 1) * 10000) / 10000 : null;
        }
        if (c.cost != null && c.priority != null) {
          c.proj_pnl = Math.round((c.priority - c.cost) * c.qty * 100);
          const expShort = (c.expiry || "").replace(/-/g, "").slice(2);
          c.cmd = `STC ${c.ticker} ${expShort} ${c.strike}C x${c.qty} @ ${fmtOptPx(c.priority)} GTC`;
        }
        if (c.dte <= 0) c.status = "已到期";
        else if (c.itm_pct == null) c.status = "待核";
        else if (c.itm_pct >= 0.10) c.status = "深实值";
        else if (c.itm_pct >= 0.0) c.status = "实值";
        else if (c.itm_pct >= -0.08) c.status = "贴近行权";
        else c.status = "虚值";
        touched++;
      }
    }
    if (D.calls && D.calls.summary) {
      const cs = D.calls.summary;
      cs.mv_usd = Math.round((D.calls.items || []).reduce((s, x) => s + (x.mv_usd || 0), 0));
      cs.pnl_usd = Math.round((D.calls.items || []).reduce((s, x) => s + (x.pnl_usd || 0), 0));
      cs.pnl_pct = cs.cost_usd > 0 ? Math.round((cs.pnl_usd / cs.cost_usd) * 10000) / 10000 : 0;
      cs.proj_pnl_usd = Math.round((D.calls.items || []).reduce((s, x) => s + (x.proj_pnl || 0), 0));
      cs.itm_cnt = (D.calls.items || []).filter((x) => x.status === "深实值" || x.status === "实值").length;
      cs.otm_cnt = (D.calls.items || []).filter((x) => x.status === "贴近行权" || x.status === "虚值").length;
    }

    // 4.5) 同步首页 Sell Put / Buy Call 精选卡片（正股价、近期目标股、期权 Mid、对应挂单价与预计盈亏）
    const optByOcc = new Map((D.options && D.options.items || []).map((x) => [x.occ, x]));
    const callByOcc = new Map((D.calls && D.calls.items || []).map((x) => [x.occ, x]));
    for (const f of (D.featured || [])) {
      if ((f.kind === "option" || f.kind === "call") && f.occ) {
        const o = f.kind === "option" ? optByOcc.get(f.occ) : callByOcc.get(f.occ);
        if (o) {
          f.px = o.mid;
          f.spot = o.spot;
          f.day_chg = o.day_chg;
          f.near_stock = o.near_stock;
          f.first_price = o.priority;
          if (f.kind === "option" && o.prio_tag) f.first_label = o.prio_tag;
          f.proj_pnl = o.proj_pnl;
          f.strategy = o.status;
          f.cmd = o.cmd;
          f.dist = (o.priority != null && o.mid) ? (o.priority / o.mid - 1) : 0;
          const reached = (f.kind === "option")
            ? (o.mid != null && o.priority != null && o.mid <= o.priority)
            : (o.mid != null && o.priority != null && o.mid >= o.priority);
          if (reached) {
            f.abs_dist = 0;
          } else {
            const nearD = (o.spot && o.near_stock) ? Math.abs(o.near_stock / o.spot - 1) : Math.abs(f.dist);
            if (f.kind === "option" && o.close1 != null && o.priority > o.close1 && o.mid && o.spot && o.delta) {
              const eqD = Math.abs((o.mid - o.priority) / (Math.max(Math.abs(o.delta), 0.2) * o.spot));
              f.abs_dist = Math.min(nearD, eqD);
            } else {
              f.abs_dist = nearD;
            }
          }
        }
      }
    }
    (D.featured || []).sort((a, b) => a.abs_dist - b.abs_dist);

    lastLiveMs = updatedMs || Date.now();
    D.meta.live_at = fmtClock(lastLiveMs);
    syncSheetsLive(byP, fx);
    updateFooterMeta();
    return touched;
  }

  // ---------------- 原表 7 张行情页签 1 分钟实时联动 ----------------
  const LIVE_SHEET_NAMES = new Set(["目标配置", "纪律检查", "核心股票", "目标卖价", "目标买价", "日本股票", "Sell Put", "Buy Call"]);
  function syncSheetsLive(byP, fx) {
    if (!D.sheets || !D.sheets.length) return;
    const xlInt = (v, sign = false) => {
      if (v == null || isNaN(v)) return "";
      const n = Math.round(v);
      const s = Math.abs(n).toLocaleString("en-US");
      if (n < 0) return "-" + s;
      return sign && n > 0 ? "+" + s : s;
    };
    const xlPct = (v, sign = false) => {
      if (v == null || isNaN(v)) return "";
      const p = (v * 100).toFixed(1) + "%";
      return sign && v > 0 ? "+" + p : p;
    };
    const xlPx = (v) => {
      if (v == null || isNaN(v)) return "";
      return Math.abs(v) >= 100 ? v.toFixed(1) : v.toFixed(2);
    };
    const cellAt = (row, colIdx) => {
      let cur = 0;
      for (const c of row) {
        if (cur === colIdx) return c;
        cur += c[2] || 1;
        if (cur > colIdx) return null;
      }
      return null;
    };
    const setCell = (row, colIdx, txt, semColor) => {
      const c = cellAt(row, colIdx);
      if (!c) return;
      c[0] = txt;
      if (semColor !== undefined) {
        const toks = (c[1] || "").split(/\s+/).filter((k) => k && k !== "g" && k !== "r");
        if (semColor) toks.push(semColor);
        c[1] = toks.join(" ");
      }
    };
    const patchNoteTs = (row, colIdx) => {
      const c = cellAt(row, colIdx);
      if (!c || !c[0]) return;
      const tag = `（实时报价 ${D.meta.live_at}）`;
      if (/（(?:更新于|实时报价|20\d{2}-\d{2}-\d{2})[^）]*）/.test(c[0])) {
        c[0] = c[0].replace(/（(?:更新于|实时报价|20\d{2}-\d{2}-\d{2})[^）]*）/, tag);
      } else {
        c[0] = c[0] + tag;
      }
    };

    const byGrpSym = new Map();
    (D.targets || []).forEach((t) => byGrpSym.set(`${t.group}:${t.ticker.toUpperCase()}`, t));
    const ps = D.portfolio && D.portfolio.summary;
    const sheetMap = new Map(D.sheets.map((s) => [s.name, s]));

    // 1) 目标配置
    const sPf = sheetMap.get("目标配置");
    if (sPf && sPf.rows) {
      if (sPf.rows[1]) setCell(sPf.rows[1], 4, fx.toFixed(2));
      if (sPf.rows[2]) patchNoteTs(sPf.rows[2], 2);
      for (let r = 5; r < sPf.rows.length; r++) {
        const row = sPf.rows[r];
        if (!row || !row.length) continue;
        const first = (row[0][0] || "").trim();
        if (first === "合计" && ps) {
          setCell(row, 7, xlInt(ps.bought_usd));
          setCell(row, 9, xlInt(ps.mv_usd));
          setCell(row, 10, xlInt(ps.pnl_usd, true));
          setCell(row, 11, ps.bought_usd > 0 ? xlPct(ps.pnl_pct, true) : "");
          setCell(row, 12, xlPct(ps.invested_w));
          break;
        }
        const p = byP.get(first.toUpperCase());
        if (!p) continue;
        setCell(row, 7, xlInt(p.bought_usd));
        if (p.px != null) setCell(row, 8, p.px.toFixed(2));
        setCell(row, 9, xlInt(p.mv_usd));
        setCell(row, 10, xlInt(p.pnl_usd, true));
        setCell(row, 11, p.pnl_pct != null ? xlPct(p.pnl_pct, true) : "");
        setCell(row, 12, xlPct(p.actual_w));
        setCell(row, 13, xlPct(p.dev, true));
        setCell(row, 14, xlInt(p.adj_shares, true));
      }
    }

    // 2) 纪律检查
    const sDisc = sheetMap.get("纪律检查");
    if (sDisc && sDisc.rows) {
      for (let r = 4; r < sDisc.rows.length; r++) {
        const row = sDisc.rows[r];
        if (!row || !row.length) continue;
        const first = (row[0][0] || "").trim();
        if (first === "合计" && ps) {
          setCell(row, 1, xlInt(ps.mv_usd));
          setCell(row, 5, xlInt(ps.trim_usd));
          setCell(row, 7, ps.trim_usd > 0 ? "⚠ 需减仓" : "✓ 全部达标", ps.trim_usd > 0 ? "r" : "g");
          break;
        }
        const p = byP.get(first.toUpperCase());
        if (!p) continue;
        setCell(row, 1, xlInt(p.mv_usd));
        setCell(row, 2, xlPct(p.actual_w));
        setCell(row, 5, xlInt(p.trim_usd));
        setCell(row, 6, xlInt(p.adj_shares, true));
        setCell(row, 7, p.status, p.adj_shares < 0 ? "r" : (p.adj_shares === 0 ? "g" : ""));
      }
    }

    // 3) 核心股票（主表 + 底部执行计划）
    const sCore = sheetMap.get("核心股票");
    if (sCore && sCore.rows) {
      if (sCore.rows[2]) patchNoteTs(sCore.rows[2], 0);
      let inPlan = false;
      let sumMv = 0, sumPnl = 0;
      let planSell = 0, planBuy = 0, sumGap = 0, releaseUsd = 0, addUsd = 0;
      for (let r = 5; r < sCore.rows.length; r++) {
        const row = sCore.rows[r];
        if (!row || !row.length) continue;
        const c0 = (row[0][0] || "").trim();
        if (c0.includes("执行计划")) { inPlan = true; continue; }
        if (!inPlan) {
          if (c0 === "合计") {
            const sumCost = sumMv - sumPnl;
            setCell(row, 26, xlInt(sumMv));
            setCell(row, 27, xlInt(sumPnl, true));
            setCell(row, 28, sumCost > 0 ? xlPct(sumPnl / sumCost, true) : "");
            continue;
          }
          const symC = cellAt(row, 1);
          const sym = symC ? (symC[0] || "").trim().toUpperCase() : "";
          const t = byGrpSym.get("core:" + sym);
          if (!t) continue;
          const p = byP.get(sym);
          if (p) {
            const adjTxt = p.adj_shares < 0 ? `减仓 ${p.adj_shares}股` : (p.adj_shares > 0 ? `加仓 +${p.adj_shares}股` : "✓ 达标");
            setCell(row, 2, adjTxt);
          } else if (t.shares > 0) {
            setCell(row, 2, `减仓 -${t.shares}股`);
          }
          if (t.px != null) setCell(row, 3, xlPx(t.px));
          setCell(row, 8, t.chg1 != null ? xlPct(t.chg1) : "—");
          setCell(row, 10, t.chg2 != null ? xlPct(t.chg2) : "—");
          setCell(row, 12, t.chg_relax != null ? xlPct(t.chg_relax) : "—");
          setCell(row, 13, t.status, t.status === "已达标" ? "g" : "");
          setCell(row, 19, t.b1_chg != null ? xlPct(t.b1_chg) : "—");
          setCell(row, 21, t.b2_chg != null ? xlPct(t.b2_chg) : "—");
          setCell(row, 23, t.b3_chg != null ? xlPct(t.b3_chg) : "—");
          if (t.shares > 0) {
            setCell(row, 26, xlInt(t.mv));
            setCell(row, 27, t.pnl != null ? xlInt(t.pnl, true) : "");
            setCell(row, 28, t.pnl_pct != null ? xlPct(t.pnl_pct, true) : "");
            sumMv += t.mv || 0;
            if (t.pnl != null) sumPnl += t.pnl;
          }
        } else {
          if (c0 === "合计") {
            setCell(row, 2, `减 ${planSell} 只 / 加 ${planBuy} 只`);
            setCell(row, 5, xlInt(sumGap, true));
            setCell(row, 13, `减仓预计释放约 $${xlInt(releaseUsd)}，加仓预计投入约 $${xlInt(addUsd)}；优先用减仓回笼资金+新增资金补欠配`);
            break;
          }
          const symC = cellAt(row, 1);
          const sym = symC ? (symC[0] || "").trim().toUpperCase() : "";
          const p = byP.get(sym);
          if (!p) {
            const tOut = byGrpSym.get("core:" + sym);
            if (tOut && tOut.shares > 0) {
              if (tOut.px != null) setCell(row, 4, xlPx(tOut.px));
              const outGap = -Math.round(tOut.mv_usd || 0);
              setCell(row, 5, xlInt(outGap, true));
              planSell++;
              sumGap += outGap;
              releaseUsd += -outGap;
            }
            continue;
          }
          const act = p.adj_shares < 0 ? "减仓卖出" : (p.adj_shares > 0 ? "加仓买入" : "已达标");
          setCell(row, 2, act);
          if (p.px != null) setCell(row, 4, xlPx(p.px));
          setCell(row, 5, xlInt(p.gap_usd, true));
          setCell(row, 6, xlInt(p.adj_shares, true));
          // 同步重算分笔挂单股数（保证 1/2/3 笔股数之和严格等于最新 adj_shares）
          const tCore = byGrpSym.get("core:" + sym);
          const trimmed1 = !!(tCore && tCore.flags && tCore.flags.includes("已卖目标①"));
          const bought2 = !!(tCore && tCore.flags && tCore.flags.includes("已买两笔"));
          const bought1 = !!(tCore && tCore.flags && tCore.flags.includes("已补买入①"));
          const adj = p.adj_shares;
          let l1 = "—", l2 = "—", l3 = "—";
          if (adj < 0) {
            const ordCnt = (tCore && tCore.plan && tCore.plan.orders) ? tCore.plan.orders.length : 2;
            const nAbs = Math.abs(adj);
            if (trimmed1 || ordCnt === 1) {
              l1 = String(adj);
            } else if (ordCnt >= 3 && nAbs >= 3) {
              const q1 = Math.ceil(nAbs / 3);
              const q2 = Math.ceil((nAbs - q1) / 2);
              const q3 = nAbs - q1 - q2;
              l1 = String(-q1);
              if (q2 > 0) l2 = String(-q2);
              if (q3 > 0) l3 = String(-q3);
            } else {
              const q1 = Math.ceil(nAbs / 2);
              const q2 = nAbs - q1;
              l1 = String(-q1);
              if (q2 > 0) l2 = String(-q2);
            }
          } else if (adj > 0) {
            if (bought2) {
              l1 = "+" + adj;
            } else if (bought1) {
              if (adj >= 5) {
                const q1 = adj - Math.ceil(adj / 2);
                const q2 = adj - q1;
                l1 = "+" + q1;
                if (q2 > 0) l2 = "+" + q2;
              } else {
                l1 = "+" + adj;
              }
            } else if (adj >= 5) {
              const q1 = Math.max(1, Math.round(adj * 0.2));
              const q3 = Math.ceil((adj - q1) / 2);
              const q2 = adj - q1 - q3;
              l1 = "+" + q1;
              if (q2 > 0) l2 = "+" + q2;
              if (q3 > 0) l3 = "+" + q3;
            } else {
              const q1 = Math.max(1, adj - Math.ceil(adj / 2));
              const q2 = adj - q1;
              l1 = "+" + q1;
              if (q2 > 0) l2 = "+" + q2;
            }
          }
          setCell(row, 8, l1);
          setCell(row, 10, l2);
          setCell(row, 12, l3);
          if (p.adj_shares < 0) planSell++;
          else if (p.adj_shares > 0) planBuy++;
          sumGap += p.gap_usd;
          if (p.gap_usd < 0) releaseUsd += -p.gap_usd;
          else if (p.gap_usd > 0) addUsd += p.gap_usd;
        }
      }
    }

    // 4) 目标卖价（主表 + 底部执行计划现价）
    const sSell = sheetMap.get("目标卖价");
    if (sSell && sSell.rows) {
      if (sSell.rows[2]) patchNoteTs(sSell.rows[2], 0);
      let inPlan = false;
      let sumMv = 0, sumPnl = 0;
      for (let r = 5; r < sSell.rows.length; r++) {
        const row = sSell.rows[r];
        if (!row || !row.length) continue;
        const c0 = (row[0][0] || "").trim();
        if (c0.includes("执行计划")) { inPlan = true; continue; }
        const symC = cellAt(row, 1);
        const sym = symC ? (symC[0] || "").trim().toUpperCase() : "";
        if (!inPlan) {
          if (c0 === "合计") {
            const sumCost = sumMv - sumPnl;
            setCell(row, 17, xlInt(sumMv));
            setCell(row, 18, xlInt(sumPnl, true));
            setCell(row, 19, sumCost > 0 ? xlPct(sumPnl / sumCost, true) : "");
            continue;
          }
          const t = byGrpSym.get("sell:" + sym);
          if (!t) continue;
          if (t.px != null) setCell(row, 2, xlPx(t.px));
          setCell(row, 7, t.chg1 != null ? xlPct(t.chg1) : "—");
          setCell(row, 9, t.chg2 != null ? xlPct(t.chg2) : "—");
          setCell(row, 11, t.chg_relax != null ? xlPct(t.chg_relax) : "—");
          setCell(row, 12, t.status, t.status === "已达标" ? "g" : "");
          if (t.shares > 0) {
            setCell(row, 17, xlInt(t.mv));
            setCell(row, 18, t.pnl != null ? xlInt(t.pnl, true) : "");
            setCell(row, 19, t.pnl_pct != null ? xlPct(t.pnl_pct, true) : "");
            sumMv += t.mv || 0;
            if (t.pnl != null) sumPnl += t.pnl;
          }
        } else {
          if (c0 === "合计") break;
          const t = byGrpSym.get("sell:" + sym);
          if (t && t.px != null) setCell(row, 4, xlPx(t.px));
        }
      }
    }

    // 5) 目标买价
    const sBuy = sheetMap.get("目标买价");
    if (sBuy && sBuy.rows) {
      if (sBuy.rows[2]) patchNoteTs(sBuy.rows[2], 0);
      for (let r = 5; r < sBuy.rows.length; r++) {
        const row = sBuy.rows[r];
        if (!row || !row.length) continue;
        const symC = cellAt(row, 1);
        const sym = symC ? (symC[0] || "").trim().toUpperCase() : "";
        const t = byGrpSym.get("buy:" + sym);
        if (!t) continue;
        if (t.px != null) setCell(row, 2, xlPx(t.px));
        setCell(row, 8, t.b1_chg != null ? xlPct(t.b1_chg) : "—");
        setCell(row, 10, t.b2_chg != null ? xlPct(t.b2_chg) : "—");
        setCell(row, 12, t.b3_chg != null ? xlPct(t.b3_chg) : "—");
      }
    }

    // 6) 日本股票
    const sJp = sheetMap.get("日本股票");
    if (sJp && sJp.rows) {
      if (sJp.rows[2]) patchNoteTs(sJp.rows[2], 0);
      let sumMv = 0, sumPnl = 0;
      for (let r = 5; r < sJp.rows.length; r++) {
        const row = sJp.rows[r];
        if (!row || !row.length) continue;
        const c0 = (row[0][0] || "").trim();
        if (c0 === "合计") {
          const sumCost = sumMv - sumPnl;
          setCell(row, 25, xlInt(sumMv));
          setCell(row, 26, xlInt(sumPnl, true));
          setCell(row, 27, sumCost > 0 ? xlPct(sumPnl / sumCost, true) : "");
          break;
        }
        const symC = cellAt(row, 1);
        const sym = symC ? (symC[0] || "").trim().toUpperCase() : "";
        const t = byGrpSym.get("jp:" + sym);
        if (!t) continue;
        if (t.px != null) setCell(row, 2, t.px.toFixed(1));
        setCell(row, 7, t.chg1 != null ? xlPct(t.chg1) : "—");
        setCell(row, 9, t.chg2 != null ? xlPct(t.chg2) : "—");
        setCell(row, 11, t.chg_relax != null ? xlPct(t.chg_relax) : "—");
        setCell(row, 12, t.status, t.status === "已达标" ? "g" : "");
        setCell(row, 18, t.b1_chg != null ? xlPct(t.b1_chg) : "—");
        setCell(row, 20, t.b2_chg != null ? xlPct(t.b2_chg) : "—");
        setCell(row, 22, t.b3_chg != null ? xlPct(t.b3_chg) : "—");
        if (t.shares > 0) {
          setCell(row, 25, xlInt(t.mv));
          setCell(row, 26, t.pnl != null ? xlInt(t.pnl, true) : "");
          setCell(row, 27, t.pnl_pct != null ? xlPct(t.pnl_pct, true) : "");
          sumMv += t.mv || 0;
          if (t.pnl != null) sumPnl += t.pnl;
        }
      }
    }

    // 7) Sell Put（正股现价、期权实时价/盘口、虚实度、状态、内在/时间值、近期目标股、推荐平仓价、预计盈亏、浮盈亏）
    const sOpt = sheetMap.get("Sell Put");
    if (sOpt && sOpt.rows && D.options && D.options.items) {
      if (sOpt.rows[2]) patchNoteTs(sOpt.rows[2], 0);
      let sumOptPnl = 0;
      let sumProjPnl = 0;
      for (let r = 5; r < sOpt.rows.length; r++) {
        const row = sOpt.rows[r];
        if (!row || !row.length) continue;
        const c0 = (row[0][0] || "").trim();
        if (c0 === "合计") {
          setCell(row, 21, xlInt(sumOptPnl, true), sumOptPnl >= 0 ? "g" : "r");
          setCell(row, 30, xlInt(sumProjPnl, true), sumProjPnl >= 0 ? "g" : "r");
          break;
        }
        const symC = cellAt(row, 1);
        const expC = cellAt(row, 2);
        const kC = cellAt(row, 4);
        if (!symC || !expC || !kC) continue;
        const sym = (symC[0] || "").trim().toUpperCase();
        const exp = (expC[0] || "").trim().slice(0, 10);
        const strike = parseFloat(String(kC[0] || "").replace(/,/g, ""));
        const o = D.options.items.find((x) => x.ticker.toUpperCase() === sym && x.expiry === exp && Math.abs(x.strike - strike) < 0.01);
        if (!o) continue;
        if (o.spot != null) setCell(row, 8, xlPx(o.spot));
        if (o.otm_pct != null) setCell(row, 9, xlPct(o.otm_pct));
        const stCol = (o.status === "深实值" || o.status === "实值承压") ? "r" : (o.status === "虚值安全" ? "g" : "");
        setCell(row, 10, o.status, stCol);
        if (o.bid_ask) setCell(row, 11, o.bid_ask);
        if (o.mid != null) setCell(row, 12, o.mid.toFixed(2));
        if (o.intrinsic != null) setCell(row, 13, o.intrinsic.toFixed(2));
        if (o.extrinsic != null) setCell(row, 14, o.extrinsic.toFixed(2));
        if (o.close1 != null) setCell(row, 17, o.close1.toFixed(2));
        if (o.close2 != null) setCell(row, 18, o.close2.toFixed(2));
        if (o.priority != null) setCell(row, 20, o.priority.toFixed(2));
        if (o.pnl_usd != null) {
          setCell(row, 21, xlInt(o.pnl_usd, true), o.pnl_usd >= 0 ? "g" : "r");
          sumOptPnl += o.pnl_usd;
        }
        if (o.t1_dist != null) setCell(row, 23, xlPct(o.t1_dist));
        if (o.near_stock != null) setCell(row, 29, xlPx(o.near_stock));
        if (o.proj_pnl != null) {
          setCell(row, 30, xlInt(o.proj_pnl, true), o.proj_pnl >= 0 ? "g" : "r");
          sumProjPnl += o.proj_pnl;
        }
      }
    }

    // 8) Buy Call（正股现价、期权实时价、止盈/锁利价、当前市值、浮盈亏、预计平仓盈亏）
    const sCall = sheetMap.get("Buy Call");
    if (sCall && sCall.rows && D.calls && D.calls.items) {
      if (sCall.rows[2]) patchNoteTs(sCall.rows[2], 0);
      let sumCallCost = 0, sumCallMv = 0, sumCallPnl = 0, sumCallProj = 0;
      for (let r = 5; r < sCall.rows.length; r++) {
        const row = sCall.rows[r];
        if (!row || !row.length) continue;
        const c0 = (row[0][0] || "").trim();
        if (c0 === "合计") {
          setCell(row, 22, xlInt(sumCallMv));
          setCell(row, 23, xlInt(sumCallPnl, true), sumCallPnl >= 0 ? "g" : "r");
          if (sumCallCost > 0) setCell(row, 24, xlPct(sumCallPnl / sumCallCost, true), sumCallPnl >= 0 ? "g" : "r");
          setCell(row, 25, xlInt(sumCallProj, true), sumCallProj >= 0 ? "g" : "r");
          break;
        }
        const symC = cellAt(row, 1);
        const expC = cellAt(row, 2);
        const kC = cellAt(row, 4);
        if (!symC || !expC || !kC) continue;
        const sym = (symC[0] || "").trim().toUpperCase();
        const exp = (expC[0] || "").trim().slice(0, 10);
        const strike = parseFloat(String(kC[0] || "").replace(/,/g, ""));
        const c = D.calls.items.find((x) => x.ticker.toUpperCase() === sym && x.expiry === exp && Math.abs(x.strike - strike) < 0.01);
        if (!c) continue;
        if (c.spot != null) setCell(row, 8, xlPx(c.spot));
        if (c.itm_pct != null) setCell(row, 9, xlPct(c.itm_pct, true));
        const stCol = (c.status === "深实值" || c.status === "实值") ? "g" : (c.status === "虚值" ? "r" : "");
        setCell(row, 10, c.status, stCol);
        if (c.bid_ask) setCell(row, 11, c.bid_ask);
        if (c.mid != null) setCell(row, 12, c.mid.toFixed(2));
        if (c.intrinsic != null) setCell(row, 13, c.intrinsic.toFixed(2));
        if (c.extrinsic != null) setCell(row, 14, c.extrinsic.toFixed(2));
        if (c.near_stock != null) setCell(row, 17, xlPx(c.near_stock));
        if (c.target_sell != null) setCell(row, 18, c.target_sell.toFixed(2));
        if (c.protect_px != null) setCell(row, 19, c.protect_px.toFixed(2));
        if (c.priority != null) setCell(row, 20, c.priority.toFixed(2));
        if (c.mv_usd != null) { setCell(row, 22, xlInt(c.mv_usd)); sumCallMv += c.mv_usd; }
        if (c.cost_usd != null) sumCallCost += c.cost_usd;
        if (c.pnl_usd != null) { setCell(row, 23, xlInt(c.pnl_usd, true), c.pnl_usd >= 0 ? "g" : "r"); sumCallPnl += c.pnl_usd; }
        if (c.pnl_pct != null) setCell(row, 24, xlPct(c.pnl_pct, true), c.pnl_pct >= 0 ? "g" : "r");
        if (c.proj_pnl != null) { setCell(row, 25, xlInt(c.proj_pnl, true), c.proj_pnl >= 0 ? "g" : "r"); sumCallProj += c.proj_pnl; }
      }
    }
  }

  function setLiveUi(mode, label, tip) {
    const pill = $("#live-pill");
    const txt = $("#live-txt");
    const refBtn = $("#live-refresh");
    const autoBtn = $("#live-auto");
    if (pill) {
      pill.className = "live-pill" + (mode ? " " + mode : "");
      if (tip) pill.title = tip;
    }
    if (txt) txt.textContent = label;
    if (refBtn) refBtn.disabled = (mode === "busy");
    if (autoBtn) {
      const on = !!getQuoteApi() && isAutoEnabled();
      autoBtn.classList.toggle("on", on);
      autoBtn.title = on ? "已开启每 1 分钟自动刷新（点击暂停）" : "自动刷新已暂停（点击开启每 1 分钟刷新）";
    }
  }

  async function refreshLiveQuotes(manual) {
    const api = getQuoteApi();
    if (!api) {
      if (manual) openQuoteApiModal();
      else setLiveUi("", "快照", "未配置实时行情接口，点击 ⚙ 配置 Cloudflare Worker 地址");
      return;
    }
    if (liveBusy) return;
    liveBusy = true;
    setLiveUi("busy", "刷新中…", `正在从 ${api} 拉取最新报价…`);
    const syms = collectQuoteSymbols();
    const CHUNK = 20;
    const chunks = [];
    for (let i = 0; i < syms.length; i += CHUNK) chunks.push(syms.slice(i, i + CHUNK));
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const tid = ctrl ? setTimeout(() => ctrl.abort(), 15000) : null;
    try {
      const fetchPart = async (part) => {
        const url = `${api}/quotes?symbols=${encodeURIComponent(part.join(","))}`;
        let lastErr;
        for (let attempt = 0; attempt < 2; attempt++) {
          try {
            const res = await fetch(url, { cache: "no-store", signal: ctrl ? ctrl.signal : undefined });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            return await res.json();
          } catch (e) {
            lastErr = e;
            if (e && e.name === "AbortError") throw e;
            if (attempt === 0) await new Promise((r) => setTimeout(r, 400));
          }
        }
        throw lastErr;
      };
      const settled = await Promise.allSettled(chunks.map(fetchPart));
      const mergedQuotes = {};
      let latestTs = 0;
      let firstErr = null;
      for (const s of settled) {
        if (s.status === "fulfilled" && s.value) {
          if (s.value.quotes) Object.assign(mergedQuotes, s.value.quotes);
          if (s.value.updated_ms && s.value.updated_ms > latestTs) latestTs = s.value.updated_ms;
        } else if (!firstErr) {
          firstErr = s.reason;
        }
      }
      const okCnt = Object.keys(mergedQuotes).length;
      if (!okCnt) throw (firstErr || new Error("未返回有效报价"));
      const ts = latestTs || Date.now();
      applyLiveQuotes(mergedQuotes, ts);
      try {
        sessionStorage.setItem(SS_LIVE_CACHE, JSON.stringify({ api, updated_ms: ts, quotes: mergedQuotes }));
      } catch (_) {}
      if (activeRedraw) activeRedraw();
      const modalEl = $("#detail-modal");
      if (modalEl && modalEl.classList.contains("open") && activeModalTargetId) {
        openTargetModal(activeModalTargetId);
      }
      setLiveUi("on", `实时 ${D.meta.live_at}`, `实时行情已更新（${okCnt}/${syms.length} 只），每 1 分钟自动刷新`);
      if (manual) showToast(`已刷新 ${okCnt}/${syms.length} 只最新报价 (${D.meta.live_at})`);
    } catch (err) {
      const msg = err && err.name === "AbortError" ? "请求超时" : (err && err.message ? err.message : "网络异常");
      setLiveUi("err", "接口异常", `实时报价获取失败：${msg}（点击 ⚙ 检查接口）`);
      if (manual) showToast(`实时刷新失败：${msg}`);
    } finally {
      if (tid) clearTimeout(tid);
      liveBusy = false;
      const refBtn = $("#live-refresh");
      if (refBtn) refBtn.disabled = false;
    }
  }

  function syncAutoTimer() {
    if (liveTimer) { clearInterval(liveTimer); liveTimer = null; }
    const api = getQuoteApi();
    const on = !!api && isAutoEnabled();
    const autoBtn = $("#live-auto");
    if (autoBtn) autoBtn.classList.toggle("on", on);
    if (on) {
      liveTimer = setInterval(() => {
        if (!document.hidden) refreshLiveQuotes(false);
      }, LIVE_INTERVAL_MS);
    }
  }

  function openQuoteApiModal() {
    let bd = $("#quote-cfg-modal");
    if (!bd) {
      bd = document.createElement("div");
      bd.id = "quote-cfg-modal";
      bd.className = "modal-backdrop";
      bd.innerHTML = `<div class="modal-dialog" style="max-width:540px" role="dialog" aria-modal="true"></div>`;
      bd.addEventListener("click", (e) => { if (e.target === bd) bd.classList.remove("open"); });
      document.body.appendChild(bd);
    }
    const dlg = $(".modal-dialog", bd);
    const cur = getQuoteApi();
    const builtIn = normalizeApiUrl(D.meta && D.meta.quote_api);
    const srcNote = getLocalApiOverride()
      ? "当前来源：本机浏览器配置（覆盖默认）"
      : (builtIn ? "当前来源：构建内嵌配置（.quote_api_url / Secret）" : "当前状态：尚未配置，仅展示最近一次快照");
    dlg.innerHTML = `
      <div class="modal-head">
        <div>
          <div class="eyebrow">LIVE QUOTES · 1-MINUTE REFRESH</div>
          <h2 class="modal-title">实时行情接口配置</h2>
        </div>
        <button class="btn" id="cfg-close" type="button">关闭 ✕</button>
      </div>
      <p class="muted" style="font-size:13px;margin:0 0 10px">填入你部署好的 Cloudflare Worker 地址后，网页打开时每 1 分钟自动刷新全部股价与 USD/JPY 汇率，并在浏览器本地实时重算市值、盈亏、偏离度与目标距离。</p>
      <label for="cfg-api-url" class="muted" style="display:block;font-size:12px;margin-bottom:6px;font-family:var(--mono)">Worker URL (${esc(srcNote)})</label>
      <input id="cfg-api-url" class="cfg-input" type="url" value="${esc(cur)}" placeholder="https://portfolio-quotes.你的子域名.workers.dev">
      <div class="cfg-row">
        <button class="btn btn-primary" id="cfg-save" type="button">保存并立即刷新</button>
        <button class="btn" id="cfg-test" type="button">测试连通</button>
        <button class="btn" id="cfg-clear" type="button">清除本机配置</button>
      </div>
      <div class="cfg-status muted" id="cfg-status"></div>
      <div class="doc-note" style="margin:14px 0 0;font-size:12.5px">隐私说明：浏览器仅向你的 Worker 发送公开股票代码（如 SPYM、NVDA、JPY=X），绝不上传任何持仓股数、成本或账户金额。</div>
    `;
    const inp = $("#cfg-api-url", dlg);
    const stEl = $("#cfg-status", dlg);
    $("#cfg-close", dlg).addEventListener("click", () => bd.classList.remove("open"));
    $("#cfg-test", dlg).addEventListener("click", async () => {
      const u = normalizeApiUrl(inp.value);
      if (!u) { stEl.className = "cfg-status neg"; stEl.textContent = "请输入以 https:// 或 http:// 开头的有效地址"; return; }
      stEl.className = "cfg-status brass-txt";
      stEl.textContent = "正在检测 /health …";
      try {
        const r = await fetch(`${u}/health`, { cache: "no-store" });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const j = await r.json();
        stEl.className = "cfg-status pos";
        stEl.textContent = `✓ 连接正常（service: ${j.service || "ok"}）`;
      } catch (e) {
        stEl.className = "cfg-status neg";
        stEl.textContent = `✗ 无法连接：${e && e.message ? e.message : "网络或 CORS 异常"}`;
      }
    });
    $("#cfg-save", dlg).addEventListener("click", () => {
      const u = normalizeApiUrl(inp.value);
      if (!u) { stEl.className = "cfg-status neg"; stEl.textContent = "请输入有效的 Worker 地址（如 https://xxx.workers.dev）"; return; }
      try {
        localStorage.setItem(LS_QUOTE_API, u);
        sessionStorage.removeItem(SS_LIVE_CACHE);
      } catch (_) {}
      setAutoEnabled(true);
      bd.classList.remove("open");
      syncAutoTimer();
      refreshLiveQuotes(true);
    });
    $("#cfg-clear", dlg).addEventListener("click", () => {
      try {
        localStorage.removeItem(LS_QUOTE_API);
        sessionStorage.removeItem(SS_LIVE_CACHE);
      } catch (_) {}
      const fallback = normalizeApiUrl(D.meta && D.meta.quote_api);
      inp.value = fallback;
      syncAutoTimer();
      if (!fallback) setLiveUi("", "快照", "未配置实时行情接口，点击 ⚙ 配置 Cloudflare Worker 地址");
      stEl.className = "cfg-status muted";
      stEl.textContent = fallback ? "已清除本机覆盖，恢复使用构建默认地址" : "已清除配置，恢复为静态快照模式";
    });
    bd.classList.add("open");
    setTimeout(() => inp && inp.focus(), 30);
  }

  function mountLiveBar() {
    const nav = $(".site-nav");
    if (!nav || $("#live-bar")) return;
    const bar = document.createElement("div");
    bar.id = "live-bar";
    bar.className = "live-bar";
    bar.innerHTML = `
      <span class="live-pill" id="live-pill" title="实时行情状态（点击配置）"><span class="live-dot"></span><span id="live-txt">快照</span></span>
      <button class="live-btn" id="live-refresh" type="button" title="立即刷新最新股价">↻</button>
      <button class="live-btn" id="live-auto" type="button" title="开启/暂停每 1 分钟自动刷新">1m</button>
      <button class="live-btn" id="live-cfg" type="button" title="配置实时行情 Worker 地址">⚙</button>
    `;
    const lockBtn = $("#vault-lock-btn");
    if (lockBtn) nav.insertBefore(bar, lockBtn);
    else nav.appendChild(bar);

    $("#live-pill", bar).addEventListener("click", () => {
      if (getQuoteApi()) refreshLiveQuotes(true);
      else openQuoteApiModal();
    });
    $("#live-refresh", bar).addEventListener("click", () => refreshLiveQuotes(true));
    $("#live-auto", bar).addEventListener("click", () => {
      if (!getQuoteApi()) { openQuoteApiModal(); return; }
      const next = !isAutoEnabled();
      setAutoEnabled(next);
      syncAutoTimer();
      showToast(next ? "已开启每 1 分钟自动刷新" : "已暂停自动刷新（仍可点 ↻ 手动刷新）");
      if (next) refreshLiveQuotes(false);
    });
    $("#live-cfg", bar).addEventListener("click", openQuoteApiModal);

    if (lastLiveMs) {
      setLiveUi("on", `实时 ${D.meta.live_at}`, "已复用会话内实时报价，每 1 分钟自动刷新");
    } else if (getQuoteApi()) {
      setLiveUi("", "连接中…", `实时行情接口：${getQuoteApi()}`);
    } else {
      setLiveUi("", "快照", "未配置实时行情接口，点击 ⚙ 配置 Cloudflare Worker 地址");
    }
  }

  // 切页前先复用 2 分钟内的会话实时缓存，避免页面闪烁旧快照价
  let cacheAgeMs = Infinity;
  const initApi = getQuoteApi();
  if (initApi) {
    try {
      const cached = JSON.parse(sessionStorage.getItem(SS_LIVE_CACHE) || "null");
      if (cached && cached.api === initApi && cached.quotes && (Date.now() - cached.updated_ms) < 120000) {
        applyLiveQuotes(cached.quotes, cached.updated_ms);
        cacheAgeMs = Date.now() - cached.updated_ms;
      }
    } catch (_) {}
  }

  // ---------------- 页面路由 ----------------
  const page = document.body.getAttribute("data-page");
  if (page === "home") renderHome();
  else if (page === "portfolio") renderPortfolio();
  else if (page === "targets") renderTargets();
  else if (page === "options") renderOptions();
  else if (page === "calls") renderCalls();
  else if (page === "manual") renderManual();
  else if (page === "sheets") renderSheets();

  mountLiveBar();
  if (initApi) {
    if (cacheAgeMs >= 45000) refreshLiveQuotes(false);
    syncAutoTimer();
  }
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && getQuoteApi() && isAutoEnabled() && (Date.now() - lastLiveMs) >= 55000) {
      refreshLiveQuotes(false);
    }
  });

  // ======================== 1. 总览页 ========================
  function renderHome() {
    const PAGE_SIZE = 9;
    let curKind = "all";
    let curPage = 1;
    function drawFeatured() {
      const filtered = D.featured.filter((x) => curKind === "all" || x.kind === curKind);
      const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
      if (curPage > totalPages) curPage = totalPages;
      if (curPage < 1) curPage = 1;
      const start = (curPage - 1) * PAGE_SIZE;
      const list = filtered.slice(start, start + PAGE_SIZE);
      const allLink = $("#featured-all-link");
      if (allLink) {
        allLink.href = curKind === "all" ? "targets.html" : `targets.html?action=${encodeURIComponent(curKind)}`;
      }
      $("#featured-count").textContent = !filtered.length
        ? "0 条"
        : (totalPages === 1 ? `共 ${filtered.length} 条` : `${start + 1}–${start + list.length} / ${filtered.length} 条`);
      $("#featured-grid").innerHTML = list.map((f) => `
        <article class="card">
          <div class="badges">
            <span class="badge brass">${esc(f.group_label)}</span>
            ${statusBadge(f.strategy)}
          </div>
          <div class="card-top">
            <div>
              <div class="card-ticker">${esc(f.ticker)}</div>
              ${(f.kind === "option" || f.kind === "call") ? `<div class="card-sub">正股 ${fmtPx(f.spot)}${dayChgHtml(f.day_chg)} → 目标 ${fmtPx(f.near_stock)}</div>` : ""}
            </div>
            <div>
              <div class="card-price">${fmtPx(f.px, f.currency)}${(f.kind === "option" || f.kind === "call") ? "" : dayChgHtml(f.day_chg)}</div>
              <div class="card-sub">${(f.kind === "option" || f.kind === "call")
                ? `${esc(f.first_label)} ${fmtPx(f.first_price)} <span class="${clsSign(f.proj_pnl)}">(${fmtMoney(f.proj_pnl, "USD", true)})</span>`
                : `首笔 ${esc(f.first_label)} ${fmtPx(f.first_price, f.currency)} (${fmtPct(f.dist)})`}</div>
            </div>
          </div>
          <p class="card-reason">${esc(f.reason)}</p>
          <div class="cmd-box">${esc(f.cmd.split(" | ").join("\n"))}</div>
          <div class="card-actions">
            <button class="btn btn-primary" data-copy="${esc(f.cmd)}">复制挂单</button>
            ${f.target_id ? `<button class="btn" data-detail="${esc(f.target_id)}">查看详情 →</button>`
                          : (f.kind === "call"
                              ? `<a class="btn" href="calls.html">Buy Call 监控 →</a>`
                              : `<a class="btn" href="options.html">Sell Put 监控 →</a>`)}
          </div>
        </article>
      `).join("") || `<div class="empty-state">当前分类下暂无优先挂单</div>`;

      const pager = $("#featured-pager");
      if (pager) {
        if (totalPages <= 1) {
          pager.style.display = "none";
          pager.innerHTML = "";
        } else {
          pager.style.display = "flex";
          const pages = [];
          for (let i = 1; i <= totalPages; i++) {
            pages.push(`<button class="btn ${i === curPage ? "btn-active" : ""}" data-page="${i}">${i}</button>`);
          }
          pager.innerHTML = `
            <span>第 ${curPage} / ${totalPages} 页 · 每页 ${PAGE_SIZE} 条 · 共 ${filtered.length} 条</span>
            <div class="pager-btns">
              <button class="btn" data-page="${curPage - 1}" ${curPage <= 1 ? "disabled" : ""}>← 上一页</button>
              ${pages.join("")}
              <button class="btn" data-page="${curPage + 1}" ${curPage >= totalPages ? "disabled" : ""}>下一页 →</button>
            </div>
          `;
        }
      }
    }

    function drawHome() {
      const p = D.portfolio.summary;
      const o = D.options.summary;
      const m = D.meta;
      $("#hero-chips").innerHTML = `
        <span class="chip">工作簿 <strong>${esc(m.workbook)}</strong></span>
        <span class="chip">汇率 <strong>USD/JPY ${m.fx}</strong></span>
        <span class="chip">跟踪标的 <strong>${m.total_tracked} 条</strong></span>
        <span class="chip">${m.live_at ? "实时" : "刷新"} <strong>${esc(m.live_at || m.portfolio_updated || m.generated_at)}</strong></span>
      `;
      $("#stamp-date").textContent = m.live_at ? ("LIVE " + m.live_at) : ("UPDATED " + (m.generated_at || "").slice(0, 10));

      $("#home-kpis").innerHTML = `
        <div class="kpi-card">
          <div class="kpi-label">目标配置总资产 / 已投</div>
          <div class="kpi-val">${fmtMoney(m.total_asset)}</div>
          <div class="kpi-sub">当前市值 ${fmtMoney(p.mv_usd)} (${(p.invested_w * 100).toFixed(1)}%) · 缺口 ${fmtMoney(p.cash_gap_usd)}</div>
        </div>
        <div class="kpi-card ${p.pnl_usd >= 0 ? "accent-green" : "accent-red"}">
          <div class="kpi-label">核心配置浮盈亏</div>
          <div class="kpi-val ${clsSign(p.pnl_usd)}">${fmtMoney(p.pnl_usd, "USD", true)}</div>
          <div class="kpi-sub">盈亏率 ${fmtPct(p.pnl_pct)} · 减仓 ${p.overweight_cnt} / 欠配 ${p.underweight_cnt}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">波段非配置仓市值</div>
          <div class="kpi-val">${fmtMoney(m.wave_mv_usd)}</div>
          <div class="kpi-sub">波段浮盈亏 <span class="${clsSign(m.wave_pnl_usd)}">${fmtMoney(m.wave_pnl_usd, "USD", true)}</span></div>
        </div>
        <div class="kpi-card ${o.pnl_usd >= 0 ? "accent-green" : "accent-red"}">
          <div class="kpi-label">Sell Put 担保 / 浮盈亏</div>
          <div class="kpi-val">${fmtMoney(o.collateral)}</div>
          <div class="kpi-sub">${o.contracts_rows} 份 ${o.total_qty} 张 · 浮盈亏 <span class="${clsSign(o.pnl_usd)}">${fmtMoney(o.pnl_usd, "USD", true)}</span> · 均 DTE ${o.avg_dte}</div>
        </div>
      `;

      drawFeatured();

      // 信号简报 2 列卡片
      const sigBlocks = [
        { title: "目标卖价 · 已达标 / 接近", key: "reached", cls: "green",
          desc: (t) => `${fmtPx(t.px, t.currency)} → 目标① ${fmtPx(t.t1, t.currency)} (${fmtPct(t.chg1)})` },
        { title: "日线超卖关注（RSI ≤ 30）", key: "oversold", cls: "green",
          desc: (t) => `现价 ${fmtPx(t.px, t.currency)} · RSI ${t.rsi14} · ${t.daily_macd}` },
        { title: "周线背离预警（防接飞刀 / 趁反弹减）", key: "divergence", cls: "red",
          desc: (t) => `现价 ${fmtPx(t.px, t.currency)} · ${t.weekly_macd} · ${t.daily_macd}` },
        { title: "纪律检查 · 超配需减仓资产", key: "overweight", cls: "red",
          custom: D.portfolio.items.filter((x) => x.adj_shares < 0) },
      ];
      $("#signal-grid").innerHTML = sigBlocks.map((b) => {
        const items = b.custom ? b.custom.map((x) => `
          <div style="display:flex;justify-content:space-between;gap:10px;padding:7px 0;border-bottom:1px solid rgba(52,60,45,.6)">
            <div><strong>${esc(x.ticker)}</strong> <span class="muted" style="font-size:12.5px">实际 ${(x.actual_w * 100).toFixed(1)}% / 目标 ${(x.target_w * 100).toFixed(0)}%</span></div>
            <div class="neg" style="font-family:var(--mono);font-size:13px">${x.adj_shares} 股 (${fmtMoney(x.trim_usd)})</div>
          </div>`).join("")
          : (D.signals[b.key] || []).slice(0, 6).map((t) => `
          <div style="display:flex;justify-content:space-between;gap:10px;padding:7px 0;border-bottom:1px solid rgba(52,60,45,.6);cursor:pointer" data-detail="${esc(t.id)}">
            <div><strong>${esc(t.ticker)}</strong> <span class="badge">${esc(t.group_label)}</span></div>
            <div class="muted" style="font-family:var(--mono);font-size:12.5px">${esc(b.desc(t))}</div>
          </div>`).join("");
        return `
          <div class="panel-box">
            <h3><span class="badge ${b.cls}" style="margin-right:8px;vertical-align:middle">${b.custom ? b.custom.length : (D.signals[b.key] || []).length}</span>${esc(b.title)}</h3>
            ${items || `<p class="muted" style="margin:0;font-size:13.5px">当前无触发项</p>`}
          </div>`;
      }).join("");
    }

    $$("#featured-tabs .btn").forEach((b) => {
      b.addEventListener("click", () => {
        $$("#featured-tabs .btn").forEach((x) => x.classList.remove("btn-active"));
        b.classList.add("btn-active");
        curKind = b.getAttribute("data-kind");
        curPage = 1;
        drawFeatured();
      });
    });
    const pagerEl = $("#featured-pager");
    if (pagerEl) {
      pagerEl.addEventListener("click", (e) => {
        const btn = e.target.closest("button[data-page]");
        if (!btn || btn.disabled) return;
        curPage = parseInt(btn.getAttribute("data-page"), 10) || 1;
        drawFeatured();
        const sec = $("#featured-grid").closest("section");
        if (sec && sec.getBoundingClientRect().top < 0) {
          sec.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
    }
    activeRedraw = drawHome;
    drawHome();
  }

  // ======================== 2. 配置与纪律 ========================
  function renderPortfolio() {
    const baseTotal = D.portfolio.total_asset;
    const inpTotal = $("#sim-total");
    inpTotal.value = baseTotal;

    const cats = [...new Set(D.portfolio.items.map((x) => x.category))];
    $("#pf-cat").innerHTML = `<option value="">全部类别</option>` + cats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");

    function draw() {
      const fx = D.portfolio.fx;
      const simTotal = Math.max(1000, parseFloat(inpTotal.value) || baseTotal);
      const q = ($("#pf-q").value || "").trim().toLowerCase();
      const cat = $("#pf-cat").value;
      const st = $("#pf-status").value;

      const computed = D.portfolio.items.map((x) => {
        const target_usd = simTotal * x.target_w;
        const actual_w = x.mv_usd / simTotal;
        const dev = actual_w - x.target_w;
        let adj = 0;
        if (x.px && x.px > 0) {
          const lot = x.currency === "JPY" ? 100 : 1;
          const rawTgt = target_usd * (x.currency === "JPY" ? fx : 1) / x.px / lot;
          const tgtSh = rawTgt > 1e-9 ? Math.ceil(rawTgt - 1e-9) * lot : 0;
          adj = Math.round(tgtSh - x.qty);
        }
        const trim_usd = adj < 0 ? Math.max(0, x.mv_usd - target_usd) : 0;
        const status = adj < 0 ? "⚠ 减仓" : (adj > 0 ? "欠配" : "✓ 达标");
        return { ...x, target_usd, actual_w, dev, adj_shares: adj, trim_usd, status };
      });

      const totMv = computed.reduce((s, x) => s + x.mv_usd, 0);
      const totBought = computed.reduce((s, x) => s + x.bought_usd, 0);
      const totPnl = computed.reduce((s, x) => s + x.pnl_usd, 0);
      const totTrim = computed.reduce((s, x) => s + x.trim_usd, 0);

      $("#pf-kpis").innerHTML = `
        <div class="kpi-card">
          <div class="kpi-label">模拟总资产 ${simTotal !== baseTotal ? "(试算)" : "(B2)"}</div>
          <div class="kpi-val">${fmtMoney(simTotal)}</div>
          <div class="kpi-sub">当前市值 ${fmtMoney(totMv)} (${(totMv / simTotal * 100).toFixed(1)}%)</div>
        </div>
        <div class="kpi-card ${totPnl >= 0 ? "accent-green" : "accent-red"}">
          <div class="kpi-label">配置持仓浮盈亏</div>
          <div class="kpi-val ${clsSign(totPnl)}">${fmtMoney(totPnl, "USD", true)}</div>
          <div class="kpi-sub">总成本 ${fmtMoney(totBought)} · 盈亏 ${fmtPct(totBought ? totPnl / totBought : 0)}</div>
        </div>
        <div class="kpi-card accent-red">
          <div class="kpi-label">需减仓金额（纪律红线）</div>
          <div class="kpi-val ${totTrim > 0 ? "neg" : "pos"}">${fmtMoney(totTrim)}</div>
          <div class="kpi-sub">超配 ${computed.filter((x) => x.adj_shares < 0).length} 项 · 欠配 ${computed.filter((x) => x.adj_shares > 0).length} 项</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">待补现金缺口</div>
          <div class="kpi-val">${fmtMoney(simTotal - totMv)}</div>
          <div class="kpi-sub">USD/JPY ${fx} · ${D.meta.live_at ? ("实时 " + D.meta.live_at) : ("制定日 " + esc(D.portfolio.plan_date))}</div>
        </div>
      `;

      const filtered = computed.filter((x) => {
        if (q && !x.ticker.toLowerCase().includes(q) && !x.category.toLowerCase().includes(q)) return false;
        if (cat && x.category !== cat) return false;
        if (st && x.status !== st) return false;
        return true;
      });
      $("#pf-count").textContent = `共 ${computed.length} 项 · 显示 ${filtered.length} 项`;
      $("#pf-tbody").innerHTML = filtered.map((x) => {
        const scale = Math.max(0.30, x.target_w * 1.4, x.actual_w * 1.15);
        const fillPct = Math.min(100, (x.actual_w / scale) * 100);
        const markPct = Math.min(100, (x.target_w / scale) * 100);
        const fcls = x.adj_shares < 0 ? "over" : (x.adj_shares === 0 ? "ok" : "");
        return `
          <tr>
            <td><strong>${esc(x.ticker)}</strong> <span class="muted" style="font-size:12px">${esc(x.category)}</span></td>
            <td class="num">${(x.target_w * 100).toFixed(0)}% / ${(x.actual_w * 100).toFixed(1)}%</td>
            <td>
              <div class="weight-bar" title="实际 ${(x.actual_w * 100).toFixed(1)}% vs 目标 ${(x.target_w * 100).toFixed(0)}%">
                <div class="weight-fill ${fcls}" style="width:${fillPct.toFixed(1)}%"></div>
                <div class="weight-target" style="left:${markPct.toFixed(1)}%"></div>
              </div>
            </td>
            <td class="num">${fmtMoney(x.target_usd)}</td>
            <td class="num">${x.qty ? x.qty + " 股" : "0"}</td>
            <td class="num">${x.cost != null ? fmtPx(x.cost, x.currency) : "—"}</td>
            <td class="num">${fmtPx(x.px, x.currency)}${x.day_chg != null ? `<div class="${clsSign(x.day_chg)}" style="font-size:11px">${fmtPct(x.day_chg)}</div>` : ""}</td>
            <td class="num">${fmtMoney(x.mv_usd)}</td>
            <td class="num ${clsSign(x.pnl_usd)}">${fmtMoney(x.pnl_usd, "USD", true)}<div style="font-size:11px">${fmtPct(x.pnl_pct)}</div></td>
            <td class="num ${x.adj_shares < 0 ? "neg" : (x.adj_shares > 0 ? "pos" : "muted")}">${x.adj_shares > 0 ? "+" + x.adj_shares : x.adj_shares} 股</td>
            <td>${statusBadge(x.status)}</td>
          </tr>`;
      }).join("");
    }

    ["input", "change"].forEach((ev) => {
      inpTotal.addEventListener(ev, draw);
      $("#pf-q").addEventListener(ev, draw);
      $("#pf-cat").addEventListener(ev, draw);
      $("#pf-status").addEventListener(ev, draw);
    });
    $("#pf-reset").addEventListener("click", () => {
      inpTotal.value = baseTotal;
      $("#pf-q").value = "";
      $("#pf-cat").value = "";
      $("#pf-status").value = "";
      draw();
    });
    activeRedraw = draw;
    draw();
  }


  // ======================== 3. 买卖目标（核心筛选页） ========================
  function renderTargets() {
    let view = "table";
    const controls = ["#tg-q", "#tg-group", "#tg-action", "#tg-status", "#tg-signal", "#tg-sort", "#tg-hold", "#tg-plan"];
    const urlParams = new URLSearchParams(location.search);
    const initAction = urlParams.get("action") || "";
    if (["sell", "buy", "option", "call"].includes(initAction)) {
      $("#tg-action").value = initAction;
    }
    const initGroup = urlParams.get("group") || "";
    if (["core", "sell", "buy", "jp", "option", "call"].includes(initGroup)) {
      $("#tg-group").value = initGroup;
    }
    function draw() {
      const q = ($("#tg-q").value || "").trim().toLowerCase();
      const grp = $("#tg-group").value;
      const act = $("#tg-action").value;
      const st = $("#tg-status").value;
      const sig = $("#tg-signal").value;
      const srt = $("#tg-sort").value;
      const onlyHold = $("#tg-hold").checked;
      const onlyPlan = $("#tg-plan").checked;

      $$("#tg-bar select").forEach((s) => s.classList.toggle("active-filter", s.id === "tg-sort" ? s.value !== "dist" : !!s.value));

      const allItems = D.targets.concat(
        ((D.options && D.options.items) || []).map((o) => {
          const reached = o.mid != null && o.priority != null && o.mid <= o.priority;
          const nearD = (o.spot && o.near_stock) ? (o.near_stock / o.spot - 1) : 0.99;
          const dist = reached ? 0 : (
            (o.close1 != null && o.priority > o.close1 && o.mid && o.spot && o.delta)
              ? Math.min(nearD, Math.abs((o.mid - o.priority) / (Math.max(Math.abs(o.delta), 0.2) * o.spot)))
              : nearD
          );
          const pnlPct = (o.open_prem && o.mid != null) ? (o.open_prem - o.mid) / o.open_prem : null;
          return {
            id: null, href: "options.html", group: "option", group_label: "Sell Put",
            ticker: `${o.ticker} ${o.strike}P`, currency: "USD",
            px: o.mid, spot: o.spot, day_chg: o.day_chg, near_stock: o.near_stock,
            breakeven: o.breakeven, priority: o.priority, prio_tag: o.prio_tag || "优先平仓", proj_pnl: o.proj_pnl,
            status: o.status, shares: o.qty, unit_label: "张",
            pnl_pct: pnlPct, mv_usd: o.collateral || 0,
            rsi14: o.rsi14, daily_macd: o.daily_macd || "", weekly_macd: o.weekly_macd || "",
            iv: o.iv, delta: o.delta,
            expiry_short: (o.expiry || "").slice(2), dte: o.dte,
            flags: [`${o.expiry} · ${o.dte}DTE`],
            note: o.advice || "", rhythm: o.advice || "", model: "Sell Put",
            plan: {
              orders: o.priority ? [{ side: "BTC", price: o.priority, dist, reached, qty: o.qty, cmd: o.cmd }] : [],
              primary_dist: dist, summary_cmd: o.cmd || "",
            },
          };
        }),
        ((D.calls && D.calls.items) || []).map((c) => {
          const reached = c.mid != null && c.priority != null && c.mid >= c.priority;
          const dist = reached ? 0 : ((c.spot && c.near_stock) ? (c.near_stock / c.spot - 1) : 0.99);
          return {
            id: null, href: "calls.html", group: "call", group_label: "Buy Call",
            ticker: `${c.ticker} ${c.strike}C`, currency: "USD",
            px: c.mid, spot: c.spot, day_chg: c.day_chg, near_stock: c.near_stock,
            protect_px: c.protect_px, target_sell: c.target_sell, priority: c.priority, proj_pnl: c.proj_pnl,
            status: c.status, shares: c.qty, unit_label: "张",
            pnl_pct: c.pnl_pct, mv_usd: c.mv_usd || 0,
            rsi14: null, daily_macd: "", weekly_macd: "",
            iv: c.iv, delta: c.delta,
            expiry_short: (c.expiry || "").slice(2), dte: c.dte,
            flags: [`${c.expiry} · ${c.dte}DTE`],
            note: c.advice || "", rhythm: c.advice || "", model: "Buy Call",
            plan: {
              orders: c.priority ? [{ side: "STC", price: c.priority, dist, reached, qty: c.qty, cmd: c.cmd }] : [],
              primary_dist: dist, summary_cmd: c.cmd || "",
            },
          };
        })
      );

      let list = allItems.filter((t) => {
        if (q && !(t.ticker.toLowerCase().includes(q) || (t.note || "").toLowerCase().includes(q) || (t.rhythm || "").toLowerCase().includes(q))) return false;
        if (grp && t.group !== grp) return false;
        if (act === "sell" && !(t.plan && t.plan.orders && t.plan.orders.length > 0 && t.plan.orders[0].side === "SELL")) return false;
        if (act === "buy" && !(t.group !== "buy" && t.plan && t.plan.orders && t.plan.orders.length > 0 && t.plan.orders[0].side === "BUY")) return false;
        if (act === "option" && t.group !== "option") return false;
        if (act === "call" && t.group !== "call") return false;
        if (st && t.status !== st) return false;
        if (onlyHold && !(t.shares > 0)) return false;
        if (onlyPlan && !(t.plan && t.plan.orders.length > 0)) return false;
        if (sig === "oversold" && !(t.rsi14 != null && t.rsi14 <= 30)) return false;
        if (sig === "overbought" && !(t.rsi14 != null && t.rsi14 >= 70)) return false;
        if (sig === "div" && !(t.weekly_macd || "").includes("背离")) return false;
        if (sig === "bull" && !(t.daily_macd || "").includes("多头增强") && !(t.daily_macd || "").includes("金叉")) return false;
        return true;
      });

      function fillKey(t) {
        if (t.plan && t.plan.orders && t.plan.orders.length) {
          const o0 = t.plan.orders[0];
          if (o0 && o0.dist != null) {
            return o0.side === "BUY" ? -o0.dist : o0.dist;
          }
          if (t.plan.primary_dist != null) return t.plan.primary_dist;
        }
        if (t.group === "buy" && t.b1_chg != null) return 10 - t.b1_chg;
        if (t.chg1 != null) return 10 + t.chg1;
        return 99;
      }

      if (srt === "dist") {
        list.sort((a, b) => fillKey(a) - fillKey(b));
      } else if (srt === "rsi_asc") {
        list.sort((a, b) => (a.rsi14 == null ? 999 : a.rsi14) - (b.rsi14 == null ? 999 : b.rsi14));
      } else if (srt === "pnl_asc") {
        list.sort((a, b) => (a.pnl_pct == null ? 999 : a.pnl_pct) - (b.pnl_pct == null ? 999 : b.pnl_pct));
      } else if (srt === "mv_desc") {
        list.sort((a, b) => (b.mv_usd || 0) - (a.mv_usd || 0));
      }

      $("#tg-count").textContent = `共 ${allItems.length} 条 · 筛选出 ${list.length} 条`;
      const container = $("#tg-out");
      if (!list.length) {
        container.innerHTML = `<div class="empty-state">没有符合条件的标的，点击「重置」恢复全部。</div>`;
        return;
      }

      if (view === "cards") {
        container.className = "card-grid-3";
        container.innerHTML = list.map((t) => {
          const ccy = t.currency;
          const cmd = t.plan && t.plan.summary_cmd;
          const isOpt = t.group === "option" || t.group === "call";
          return `
            <article class="card">
              <div class="badges">
                <span class="badge brass">${esc(t.group_label)}</span>
                ${statusBadge(t.status)}
                ${t.flags.map((f) => `<span class="badge">${esc(f)}</span>`).join("")}
              </div>
              <div class="card-top">
                <div>
                  <div class="card-ticker">${esc(t.ticker)}</div>
                  ${isOpt ? `<div class="card-sub">正股 ${fmtPx(t.spot)}${dayChgHtml(t.day_chg)} → 目标 ${fmtPx(t.near_stock)}</div>` : ""}
                </div>
                <div>
                  <div class="card-price">${fmtPx(t.px, ccy)}${isOpt ? "" : dayChgHtml(t.day_chg)}</div>
                  <div class="card-sub">${t.shares ? `${t.shares}${t.unit_label || "股"} · <span class="${clsSign(t.pnl_pct)}">${fmtPct(t.pnl_pct)}</span>` : "空仓观察"}</div>
                </div>
              </div>
              <div class="ladder">
                ${t.group === "option" ? `
                  <div class="ladder-cell"><span class="l-k">真实保本</span><span class="l-v">${fmtPx(t.breakeven)}</span></div>
                  <div class="ladder-cell"><span class="l-k">${esc(t.prio_tag || "优先平仓")}</span><span class="l-v pos">${fmtPx(t.priority)}</span><span class="l-d ${clsSign(t.proj_pnl)}">${fmtMoney(t.proj_pnl, "USD", true)}</span></div>
                  <div class="ladder-cell"><span class="l-k">近期目标股</span><span class="l-v">${fmtPx(t.near_stock)}</span></div>
                ` : (t.group === "call" ? `
                  <div class="ladder-cell"><span class="l-k">锁利/止损</span><span class="l-v">${fmtPx(t.protect_px)}</span></div>
                  <div class="ladder-cell"><span class="l-k">推荐卖出</span><span class="l-v pos">${fmtPx(t.priority)}</span><span class="l-d ${clsSign(t.proj_pnl)}">${fmtMoney(t.proj_pnl, "USD", true)}</span></div>
                  <div class="ladder-cell"><span class="l-k">目标卖①</span><span class="l-v">${fmtPx(t.target_sell)}</span></div>
                ` : (t.group === "buy" ? `
                  <div class="ladder-cell"><span class="l-k">买入①</span><span class="l-v">${fmtPx(t.b1, ccy)}</span><span class="l-d pos">${fmtPct(t.b1_chg)}</span></div>
                  <div class="ladder-cell"><span class="l-k">买入②</span><span class="l-v">${fmtPx(t.b2, ccy)}</span><span class="l-d pos">${fmtPct(t.b2_chg)}</span></div>
                  <div class="ladder-cell"><span class="l-k">买入③</span><span class="l-v">${fmtPx(t.b3, ccy)}</span><span class="l-d pos">${fmtPct(t.b3_chg)}</span></div>
                ` : `
                  <div class="ladder-cell"><span class="l-k">宽松卖</span><span class="l-v">${fmtPx(t.t_relax, ccy)}</span><span class="l-d muted">${fmtPct(t.chg_relax)}</span></div>
                  <div class="ladder-cell"><span class="l-k">卖价①</span><span class="l-v">${fmtPx(t.t1, ccy)}</span><span class="l-d brass-txt">${fmtPct(t.chg1)}</span></div>
                  <div class="ladder-cell"><span class="l-k">卖价②</span><span class="l-v">${fmtPx(t.t2, ccy)}</span><span class="l-d muted">${fmtPct(t.chg2)}</span></div>
                `))}
              </div>
              <div class="badges">
                ${isOpt
                  ? `<span class="badge">IV ${t.iv != null ? (t.iv * 100).toFixed(0) + "%" : "—"}</span><span class="badge">Delta ${t.delta != null ? t.delta.toFixed(2) : "—"}</span>${t.rsi14 != null ? rsiBadge(t.rsi14) : ""}`
                  : `${rsiBadge(t.rsi14)}${macdBadge("日", t.daily_macd)}${macdBadge("周", t.weekly_macd)}`}
              </div>
              ${cmd ? `<div class="cmd-box">${esc(cmd.split(" | ").join("\n"))}</div>` : `<p class="card-reason">${esc(t.rhythm || t.note || "暂无挂单")}</p>`}
              <div class="card-actions">
                ${cmd ? `<button class="btn btn-primary" data-copy="${esc(cmd)}">复制挂单</button>` : `<span class="card-sub">${esc(t.model)}</span>`}
                ${t.id ? `<button class="btn" data-detail="${esc(t.id)}">详情 →</button>` : `<a class="btn" href="${esc(t.href)}">${esc(t.group_label)} 监控 →</a>`}
              </div>
            </article>`;
        }).join("");
      } else {
        container.className = "table-wrap";
        container.innerHTML = `
          <table class="data-table compact">
            <thead>
              <tr>
                <th>标的</th><th>分类</th><th class="num">现价</th><th class="num">首笔挂单</th><th class="num">宽松/买①</th>
                <th class="num">卖①/买②</th><th class="num">卖②/买③</th><th>状态</th>
                <th class="num">持仓 / 盈亏</th><th class="num">RSI</th><th>日/周 MACD</th><th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${list.map((t) => {
                const ccy = t.currency;
                const cmd = t.plan && t.plan.summary_cmd;
                const o0 = t.plan && t.plan.orders && t.plan.orders[0];
                const isOpt = t.group === "option" || t.group === "call";
                let ordHtml = `<span class="muted">—</span>`;
                if (o0) {
                  if (isOpt) {
                    const verb = o0.side === "BTC" ? "平" : "卖";
                    const distTxt = o0.reached ? "已达位" : fmtPct(o0.dist);
                    ordHtml = `<strong class="pos">${verb} ${fmtPx(o0.price, ccy)}</strong><div class="card-sub">${distTxt} <span class="${clsSign(t.proj_pnl)}">${fmtMoney(t.proj_pnl, "USD", true)}</span></div>`;
                  } else {
                    ordHtml = `<strong class="${o0.side === "BUY" ? "pos" : "brass-txt"}">${o0.side === "BUY" ? "买" : "卖"} ${fmtPx(o0.price, ccy)}</strong>${o0.dist != null ? `<div class="card-sub">${fmtPct(o0.dist)}</div>` : ""}`;
                  }
                }
                const rowAttr = t.id ? `data-detail="${esc(t.id)}"` : `data-href="${esc(t.href)}"`;
                const col4 = t.group === "option" ? fmtPx(t.breakeven) : (t.group === "call" ? fmtPx(t.protect_px) : (t.group === "buy" ? fmtPx(t.b1, ccy) : fmtPx(t.t_relax, ccy)));
                const col5 = t.group === "option" ? fmtPx(t.priority) : (t.group === "call" ? fmtPx(t.target_sell) : (t.group === "buy" ? fmtPx(t.b2, ccy) : fmtPx(t.t1, ccy)));
                const col6 = isOpt ? `股→${fmtPx(t.near_stock)}` : (t.group === "buy" ? fmtPx(t.b3, ccy) : fmtPx(t.t2, ccy));
                const techCell = (t.group === "call")
                  ? `IV ${t.iv != null ? (t.iv * 100).toFixed(0) + "%" : "—"} / Δ ${t.delta != null ? t.delta.toFixed(2) : "—"}`
                  : `${esc(t.daily_macd || "—")} / <span class="${(t.weekly_macd || "").includes("背离") ? "neg" : "muted"}">${esc(t.weekly_macd || "—")}</span>`;
                const symSub = isOpt
                  ? `<div style="font-size:11px" class="muted">${esc(t.expiry_short || "")}</div>`
                  : (t.flags.length ? `<div style="font-size:11px" class="brass-txt">${esc(t.flags.join("·"))}</div>` : "");
                const catSub = isOpt
                  ? `<div style="font-size:11px;margin-top:2px" class="${t.dte <= 14 ? "neg" : "muted"}">${t.dte}DTE</div>`
                  : "";
                return `
                  <tr class="clickable" ${rowAttr}>
                    <td class="nowrap"><strong>${esc(t.ticker)}</strong>${symSub}</td>
                    <td class="nowrap"><span class="badge">${esc(t.group_label)}</span>${catSub}</td>
                    <td class="num">${fmtPx(t.px, ccy)}${isOpt
                      ? `<div class="card-sub">股${fmtPx(t.spot)}</div>`
                      : (t.day_chg != null ? `<div class="${clsSign(t.day_chg)}" style="font-size:11px">${fmtPct(t.day_chg)}</div>` : "")}</td>
                    <td class="num nowrap">${ordHtml}</td>
                    <td class="num">${col4}</td>
                    <td class="num brass-txt">${col5}</td>
                    <td class="num">${col6}</td>
                    <td>${statusBadge(t.status)}</td>
                    <td class="num">${t.shares ? `${t.shares}${t.unit_label || "股"} <span class="${clsSign(t.pnl_pct)}">${fmtPct(t.pnl_pct)}</span>` : "—"}</td>
                    <td class="num">${t.rsi14 != null ? t.rsi14.toFixed(1) : "—"}</td>
                    <td style="font-size:12px">${techCell}</td>
                    <td>${cmd ? `<button class="btn" data-copy="${esc(cmd)}">复制</button>` : "—"}</td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>`;
      }
    }

    controls.forEach((s) => $(s).addEventListener("input", draw));
    controls.forEach((s) => $(s).addEventListener("change", draw));
    $$("#tg-view .btn").forEach((b) => b.addEventListener("click", () => {
      $$("#tg-view .btn").forEach((x) => x.classList.remove("btn-active"));
      b.classList.add("btn-active");
      view = b.getAttribute("data-view");
      draw();
    }));
    $("#tg-reset").addEventListener("click", () => {
      $("#tg-q").value = ""; $("#tg-group").value = ""; $("#tg-action").value = "";
      $("#tg-status").value = ""; $("#tg-signal").value = ""; $("#tg-sort").value = "dist";
      $("#tg-hold").checked = false; $("#tg-plan").checked = false;
      if (location.search && history.replaceState) {
        history.replaceState(null, "", location.pathname + location.hash);
      }
      draw();
    });
    activeRedraw = draw;
    draw();
  }


  // ======================== 4. Sell Put ========================
  function renderOptions() {
    let view = "cards";
    function draw() {
      const s = D.options.summary;
      const ratio = D.meta.total_asset ? (s.collateral / D.meta.total_asset * 100).toFixed(1) : "—";
      $("#opt-kpis").innerHTML = `
        <div class="kpi-card accent-red">
          <div class="kpi-label">合计担保资金 / 占总资产</div>
          <div class="kpi-val">${fmtMoney(s.collateral)}</div>
          <div class="kpi-sub">占总资产 ${ratio}% · ${s.contracts_rows} 份 / ${s.total_qty} 张</div>
        </div>
        <div class="kpi-card ${s.pnl_usd >= 0 ? "accent-green" : "accent-red"}">
          <div class="kpi-label">未实现浮盈亏</div>
          <div class="kpi-val ${clsSign(s.pnl_usd)}">${fmtMoney(s.pnl_usd, "USD", true)}</div>
          <div class="kpi-sub">已收 ${fmtMoney(s.prem_collected)} · 按推荐价平仓预计 <span class="${clsSign(s.proj_pnl_usd)}">${fmtMoney(s.proj_pnl_usd, "USD", true)}</span></div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">合约风险分布</div>
          <div class="kpi-val">${s.deep_itm} 深实 / ${s.itm} 承压</div>
          <div class="kpi-sub">虚值安全 ${s.safe} 份 · 21 DTE 为滚动警戒线</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">加权平均 DTE</div>
          <div class="kpi-val">${s.avg_dte} 天</div>
          <div class="kpi-sub">${D.meta.live_at ? ("正股+期权实时 " + D.meta.live_at) : ("更新于 " + esc(D.options.updated || D.meta.generated_at))}</div>
        </div>
      `;

      const q = ($("#opt-q").value || "").trim().toLowerCase();
      const st = $("#opt-status").value;
      const pnlf = $("#opt-pnl").value;
      const list = D.options.items.filter((o) => {
        if (q && !o.ticker.toLowerCase().includes(q) && !o.advice.toLowerCase().includes(q)) return false;
        if (st && o.status !== st) return false;
        if (pnlf === "loss" && !(o.pnl_usd != null && o.pnl_usd < 0)) return false;
        if (pnlf === "win" && !(o.pnl_usd != null && o.pnl_usd >= 0)) return false;
        return true;
      });
      $("#opt-count").textContent = `共 ${D.options.items.length} 份 · 显示 ${list.length} 份`;
      const out = $("#opt-out");
      if (!list.length) {
        out.innerHTML = `<div class="empty-state">无匹配合约</div>`;
        return;
      }
      if (view === "cards") {
        out.className = "card-grid-2";
        out.innerHTML = list.map((o) => {
          const dtePct = Math.min(100, (o.dte / 120) * 100);
          return `
            <article class="card">
              <div class="card-top">
                <div>
                  <div class="badges" style="margin-bottom:6px">
                    ${statusBadge(o.status)}
                    <span class="badge">${esc(o.expiry)} · ${o.dte} DTE</span>
                    <span class="badge brass">${o.qty} 张 · 担保 ${fmtMoney(o.collateral)}</span>
                  </div>
                  <div class="card-ticker">${esc(o.ticker)} ${o.strike}P</div>
                  <div class="card-sub">正股 <strong>${fmtPx(o.spot)}</strong>${dayChgHtml(o.day_chg)} → 目标股 <strong>${fmtPx(o.near_stock)}</strong> (${fmtPct(o.otm_pct)}) · 保本 ${fmtPx(o.breakeven)}</div>
                </div>
                <div>
                  <div class="card-price ${clsSign(o.pnl_usd)}">${fmtMoney(o.pnl_usd, "USD", true)}</div>
                  <div class="card-sub">开仓 ${fmtPx(o.open_prem)} / 现 Mid ${fmtPx(o.mid)}</div>
                </div>
              </div>
              <div class="dte-bar"><div class="dte-fill ${o.dte <= 21 ? "warn" : ""}" style="width:${dtePct.toFixed(1)}%"></div></div>
              <div class="ladder">
                <div class="ladder-cell" style="border-color:rgba(136,202,147,.55)"><span class="l-k">优先挂单 (${esc(o.prio_tag || "保本快走")})</span><span class="l-v pos">${fmtPx(o.priority)} <span class="${clsSign(o.proj_pnl)}" style="font-size:12px">(${fmtMoney(o.proj_pnl, "USD", true)})</span></span></div>
                <div class="ladder-cell"><span class="l-k">50% 止盈价</span><span class="l-v">${fmtPx(o.stop50)}${(o.mid != null && o.stop50 != null && o.mid <= o.stop50) ? ' <span class="pos" style="font-size:11px">已达标</span>' : ""}</span></div>
                <div class="ladder-cell"><span class="l-k">平仓①(BSM) / 近期股</span><span class="l-v">${fmtPx(o.close1)} / ${fmtPx(o.near_stock)}</span></div>
              </div>
              <div class="badges">
                <span class="badge">IV ${o.iv != null ? (o.iv * 100).toFixed(0) + "%" : "—"}</span>
                <span class="badge">Delta ${o.delta != null ? o.delta.toFixed(2) : "—"}</span>
                <span class="badge">时间值 ${fmtPx(o.extrinsic)}</span>
                ${rsiBadge(o.rsi14)}
                ${macdBadge("周", o.weekly_macd)}
              </div>
              <p class="card-reason">${esc(o.advice)}</p>
              <div class="cmd-box">${esc(o.cmd)}</div>
              <div class="card-actions">
                <button class="btn btn-primary" data-copy="${esc(o.cmd)}">复制平仓指令</button>
                <span class="card-sub">盘口 ${esc(o.bid_ask || "—")}</span>
              </div>
            </article>`;
        }).join("");
      } else {
        out.className = "table-wrap";
        out.innerHTML = `
          <table class="data-table compact">
            <thead>
              <tr>
                <th>合约</th><th class="num">DTE</th><th class="num">张</th><th class="num">开仓/Mid</th>
                <th class="num">保本/正股</th><th>状态</th><th class="num">优先挂单(预计盈亏)</th>
                <th class="num">50%止盈</th><th class="num">平①/平②</th><th class="num">IV/Δ</th>
                <th class="num">浮盈亏</th><th class="num">担保</th><th>指令</th>
              </tr>
            </thead>
            <tbody>
              ${list.map((o) => `
                <tr>
                  <td class="nowrap"><strong>${esc(o.ticker)} ${o.strike}P</strong><div class="card-sub">${esc(o.expiry)}</div></td>
                  <td class="num ${o.dte <= 21 ? "neg" : ""}">${o.dte}</td>
                  <td class="num">${o.qty}</td>
                  <td class="num">${fmtPx(o.open_prem)} / ${fmtPx(o.mid)}</td>
                  <td class="num">${fmtPx(o.breakeven)} / ${fmtPx(o.spot)}${dayChgHtml(o.day_chg)}</td>
                  <td>${statusBadge(o.status)}</td>
                  <td class="num"><strong class="pos">${fmtPx(o.priority)}</strong><div class="card-sub ${clsSign(o.proj_pnl)}">${fmtMoney(o.proj_pnl, "USD", true)} · ${esc(o.prio_tag || "")}</div></td>
                  <td class="num">${fmtPx(o.stop50)}</td>
                  <td class="num">${fmtPx(o.close1)} / ${fmtPx(o.close2)}</td>
                  <td class="num">${o.iv != null ? (o.iv * 100).toFixed(0) + "%" : "—"} / ${o.delta != null ? o.delta.toFixed(2) : "—"}</td>
                  <td class="num ${clsSign(o.pnl_usd)}">${fmtMoney(o.pnl_usd, "USD", true)}</td>
                  <td class="num">${fmtMoney(o.collateral)}</td>
                  <td><button class="btn" data-copy="${esc(o.cmd)}">复制</button></td>
                </tr>`).join("")}
            </tbody>
          </table>`;
      }
    }
    const cBox = $("#opt-cands");
    const cands = (D.options && D.options.candidates) || [];
    if (cBox && cands.length) {
      cBox.innerHTML = `
        <div class="page-head" style="margin-bottom:14px">
          <div>
            <div class="eyebrow">CSP WATCHLIST · STANDBY</div>
            <h2 style="margin:4px 0 4px">备选开仓参考（等 1 月中到期减负后启用）</h2>
            <p>按单张担保 ≤ $10,000 筛选的低压补仓型 Put 候选，待现有合约清理、保证金宽裕后再择机开仓。</p>
          </div>
        </div>
        <div class="table-wrap">
          <table class="data-table compact">
            <thead>
              <tr>
                <th>合约</th><th class="num">DTE</th><th class="num">正股现价</th><th class="num">虚实度</th>
                <th class="num">参考权利金</th><th class="num">有效接盘价</th><th class="num">估算年化</th>
                <th class="num">单张担保</th><th>入选逻辑与择时提示</th><th>指令</th>
              </tr>
            </thead>
            <tbody>
              ${cands.map((c) => `
                <tr>
                  <td class="nowrap"><strong>${esc(c.ticker)} ${c.strike}P</strong><div class="card-sub">${esc(c.expiry)}</div></td>
                  <td class="num">${c.dte}</td>
                  <td class="num">${fmtPx(c.spot)}</td>
                  <td class="num pos">${fmtPct(c.otm_pct, true)}</td>
                  <td class="num"><strong>${fmtPx(c.mid)}</strong><div class="card-sub">${fmtMoney(c.prem_usd)}</div></td>
                  <td class="num">${fmtPx(c.breakeven)}</td>
                  <td class="num pos"><strong>${fmtPct(c.ann_yield)}</strong></td>
                  <td class="num">${fmtMoney(c.collateral)}</td>
                  <td>${esc(c.reason)}</td>
                  <td><button class="btn" data-copy="${esc(c.cmd)}">复制</button></td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>`;
    }
    ["#opt-q", "#opt-status", "#opt-pnl"].forEach((s) => {
      $(s).addEventListener("input", draw);
      $(s).addEventListener("change", draw);
    });
    $$("#opt-view .btn").forEach((b) => b.addEventListener("click", () => {
      $$("#opt-view .btn").forEach((x) => x.classList.remove("btn-active"));
      b.classList.add("btn-active");
      view = b.getAttribute("data-view");
      draw();
    }));
    $("#opt-reset").addEventListener("click", () => {
      $("#opt-q").value = ""; $("#opt-status").value = ""; $("#opt-pnl").value = "";
      draw();
    });
    activeRedraw = draw;
    draw();
  }

  // ======================== 4.5 Buy Call ========================
  function renderCalls() {
    let view = "cards";
    function draw() {
      const box = D.calls || { items: [], summary: {} };
      const s = box.summary || {};
      const items = box.items || [];
      $("#call-kpis").innerHTML = `
        <div class="kpi-card">
          <div class="kpi-label">当前市值 / 投入本金</div>
          <div class="kpi-val">${fmtMoney(s.mv_usd || 0)}</div>
          <div class="kpi-sub">本金 ${fmtMoney(s.cost_usd || 0)} · ${s.contracts_rows || 0} 份 / ${s.total_qty || 0} 张</div>
        </div>
        <div class="kpi-card ${(s.pnl_usd || 0) >= 0 ? "accent-green" : "accent-red"}">
          <div class="kpi-label">未实现浮盈亏</div>
          <div class="kpi-val ${clsSign(s.pnl_usd)}">${fmtMoney(s.pnl_usd || 0, "USD", true)}</div>
          <div class="kpi-sub">盈亏率 ${fmtPct(s.pnl_pct)} · 按推荐价卖出预计 <span class="${clsSign(s.proj_pnl_usd)}">${fmtMoney(s.proj_pnl_usd || 0, "USD", true)}</span></div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">合约实虚分布</div>
          <div class="kpi-val">${s.itm_cnt || 0} 实值 / ${s.otm_cnt || 0} 虚值</div>
          <div class="kpi-sub">买方最大风险为本金，临期注意 Theta 加速衰减</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">加权平均 DTE</div>
          <div class="kpi-val">${s.avg_dte || 0} 天</div>
          <div class="kpi-sub">${D.meta.live_at ? ("正股+期权实时 " + D.meta.live_at) : ("更新于 " + esc(box.updated || D.meta.generated_at))}</div>
        </div>
      `;

      const q = ($("#call-q").value || "").trim().toLowerCase();
      const list = items.filter((c) => !q || c.ticker.toLowerCase().includes(q) || (c.advice || "").toLowerCase().includes(q));
      $("#call-count").textContent = `共 ${items.length} 份 · 显示 ${list.length} 份`;
      const out = $("#call-out");
      if (!list.length) {
        out.innerHTML = `<div class="empty-state">当前无持仓 Buy Call 合约（可在 gen_buy_call.py 的 POSITIONS 中添加）</div>`;
        return;
      }
      if (view === "cards") {
        out.className = "card-grid-2";
        out.innerHTML = list.map((c) => {
          const dtePct = Math.min(100, (c.dte / 90) * 100);
          return `
            <article class="card">
              <div class="card-top">
                <div>
                  <div class="badges" style="margin-bottom:6px">
                    ${statusBadge(c.status)}
                    <span class="badge">${esc(c.expiry)} · ${c.dte} DTE</span>
                    <span class="badge brass">${c.qty} 张 · 本金 ${fmtMoney(c.cost_usd)}</span>
                  </div>
                  <div class="card-ticker">${esc(c.ticker)} ${c.strike}C</div>
                  <div class="card-sub">正股 <strong>${fmtPx(c.spot)}</strong>${dayChgHtml(c.day_chg)} → 目标股 <strong>${fmtPx(c.near_stock)}</strong> (${fmtPct(c.itm_pct)}) · 到期保本 ${fmtPx(c.breakeven)}</div>
                </div>
                <div>
                  <div class="card-price ${clsSign(c.pnl_usd)}">${fmtMoney(c.pnl_usd, "USD", true)} <span style="font-size:13px">(${fmtPct(c.pnl_pct)})</span></div>
                  <div class="card-sub">成本 ${fmtPx(c.cost)} / 现 Mid ${fmtPx(c.mid)} · 市值 ${fmtMoney(c.mv_usd)}</div>
                </div>
              </div>
              <div class="dte-bar"><div class="dte-fill ${c.dte <= 14 ? "warn" : ""}" style="width:${dtePct.toFixed(1)}%"></div></div>
              <div class="ladder">
                <div class="ladder-cell" style="border-color:rgba(136,202,147,.55)"><span class="l-k">推荐卖出价</span><span class="l-v pos">${fmtPx(c.priority)} <span class="${clsSign(c.proj_pnl)}" style="font-size:12px">(${fmtMoney(c.proj_pnl, "USD", true)})</span></span></div>
                <div class="ladder-cell"><span class="l-k">锁利 / 止损保护</span><span class="l-v">${fmtPx(c.protect_px)}</span></div>
                <div class="ladder-cell"><span class="l-k">目标卖价① (股→${fmtPx(c.near_stock)})</span><span class="l-v">${fmtPx(c.target_sell)}</span></div>
              </div>
              <div class="badges">
                <span class="badge">IV ${c.iv != null ? (c.iv * 100).toFixed(0) + "%" : "—"}</span>
                <span class="badge">Delta ${c.delta != null ? c.delta.toFixed(2) : "—"}</span>
                <span class="badge">内在 ${fmtPx(c.intrinsic)}</span>
                <span class="badge">时间值 ${fmtPx(c.extrinsic)}</span>
              </div>
              <p class="card-reason">${esc(c.advice)}</p>
              <div class="cmd-box">${esc(c.cmd)}</div>
              <div class="card-actions">
                <button class="btn btn-primary" data-copy="${esc(c.cmd)}">复制卖出指令</button>
                <span class="card-sub">盘口 ${esc(c.bid_ask || "—")}</span>
              </div>
            </article>`;
        }).join("");
      } else {
        out.className = "table-wrap";
        out.innerHTML = `
          <table class="data-table compact">
            <thead>
              <tr>
                <th>合约</th><th class="num">DTE</th><th class="num">张</th><th class="num">成本/Mid</th>
                <th class="num">保本/正股</th><th>状态</th><th class="num">推荐卖出(预计盈亏)</th>
                <th class="num">锁利/止损</th><th class="num">目标①(目标股)</th><th class="num">IV/Δ</th>
                <th class="num">浮盈亏</th><th class="num">市值</th><th>指令</th>
              </tr>
            </thead>
            <tbody>
              ${list.map((c) => `
                <tr>
                  <td class="nowrap"><strong>${esc(c.ticker)} ${c.strike}C</strong><div class="card-sub">${esc(c.expiry)}</div></td>
                  <td class="num ${c.dte <= 14 ? "neg" : ""}">${c.dte}</td>
                  <td class="num">${c.qty}</td>
                  <td class="num">${fmtPx(c.cost)} / ${fmtPx(c.mid)}</td>
                  <td class="num">${fmtPx(c.breakeven)} / ${fmtPx(c.spot)}${dayChgHtml(c.day_chg)}</td>
                  <td>${statusBadge(c.status)}</td>
                  <td class="num"><strong class="pos">${fmtPx(c.priority)}</strong><div class="card-sub ${clsSign(c.proj_pnl)}">${fmtMoney(c.proj_pnl, "USD", true)}</div></td>
                  <td class="num">${fmtPx(c.protect_px)}</td>
                  <td class="num">${fmtPx(c.target_sell)}<div class="card-sub">股→${fmtPx(c.near_stock)}</div></td>
                  <td class="num">${c.iv != null ? (c.iv * 100).toFixed(0) + "%" : "—"} / ${c.delta != null ? c.delta.toFixed(2) : "—"}</td>
                  <td class="num ${clsSign(c.pnl_usd)}">${fmtMoney(c.pnl_usd, "USD", true)}<div class="card-sub">${fmtPct(c.pnl_pct)}</div></td>
                  <td class="num">${fmtMoney(c.mv_usd)}</td>
                  <td><button class="btn" data-copy="${esc(c.cmd)}">复制</button></td>
                </tr>`).join("")}
            </tbody>
          </table>`;
      }
    }
    $("#call-q").addEventListener("input", draw);
    $$("#call-view .btn").forEach((b) => b.addEventListener("click", () => {
      $$("#call-view .btn").forEach((x) => x.classList.remove("btn-active"));
      b.classList.add("btn-active");
      view = b.getAttribute("data-view");
      draw();
    }));
    $("#call-reset").addEventListener("click", () => { $("#call-q").value = ""; draw(); });
    activeRedraw = draw;
    draw();
  }

  // ======================== 5. 手册与规则 ========================
  function renderManual() {
    let tab = "all";
    function renderSection(sec, tag) {
      const blocks = sec.blocks.map((b) => {
        if (b.type === "note") return `<div class="doc-note">${esc(b.text)}</div>`;
        if (b.type === "checklist") {
          return `<ul class="chk-list">${b.items.map((it) => `<li class="chk-item"><span>☐ ${esc(it)}</span></li>`).join("")}</ul>`;
        }
        if (b.type === "table") {
          return `
            <div class="table-wrap" style="margin:10px 0">
              <table class="data-table">
                <thead><tr>${b.headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead>
                <tbody>${b.rows.map((row) => `<tr>${row.map((c, i) => `<td class="${i === 0 ? "brass-txt" : ""}">${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody>
              </table>
            </div>`;
        }
        return "";
      }).join("");
      return `<section class="doc-section"><div class="eyebrow">${esc(tag)}</div><h3>${esc(sec.title)}</h3>${blocks}</section>`;
    }

    function drawDocs() {
      const q = ($("#man-q").value || "").trim().toLowerCase();
      const all = [
        ...(tab !== "rules" ? D.manual.csp.sections.map((s) => ({ s, tag: "CSP 策略手册" })) : []),
        ...(tab !== "csp" ? D.manual.rules.sections.map((s) => ({ s, tag: "规则备忘" })) : []),
      ].filter(({ s }) => !q || JSON.stringify(s).toLowerCase().includes(q));
      $("#man-content").innerHTML = all.map(({ s, tag }) => renderSection(s, tag)).join("") || `<div class="empty-state">未找到匹配规则</div>`;
    }

    $$("#man-tabs .btn").forEach((b) => b.addEventListener("click", () => {
      $$("#man-tabs .btn").forEach((x) => x.classList.remove("btn-active"));
      b.classList.add("btn-active");
      tab = b.getAttribute("data-tab");
      drawDocs();
    }));
    $("#man-q").addEventListener("input", drawDocs);
    drawDocs();

    // 交互式 CSP 速算器
    function calcCSP() {
      const s = parseFloat($("#c-spot").value) || 0;
      const k = parseFloat($("#c-strike").value) || 0;
      const p = parseFloat($("#c-prem").value) || 0;
      const q = Math.max(1, parseInt($("#c-qty").value, 10) || 1);
      const eff = k - p;
      const cash = k * 100 * q;
      const yld = k > 0 ? (p / k) : 0;
      const buf = s > 0 ? (1 - eff / s) : 0;
      const otm = s > 0 ? (1 - k / s) : 0;
      const pctOfPort = D.meta.total_asset ? (cash / D.meta.total_asset) : 0;
      $("#c-eff").textContent = fmtPx(eff);
      $("#c-cash").textContent = fmtMoney(cash);
      $("#c-yld").textContent = (yld * 100).toFixed(2) + "%";
      $("#c-buf").textContent = (buf * 100).toFixed(1) + "%";
      $("#c-otm").textContent = (otm * 100).toFixed(1) + "%";
      $("#c-ratio").textContent = (pctOfPort * 100).toFixed(1) + "%";
      $("#c-ratio").className = "v " + (pctOfPort > 0.05 ? "neg" : "pos");
      const warn = [];
      if (s > 0 && k > s * 0.90) warn.push("行权价高于现价 90%");
      if (pctOfPort > 0.05) warn.push(`担保占总资产 ${(pctOfPort * 100).toFixed(1)}%（超 5% 红线）`);
      $("#c-warn").textContent = warn.length ? "⚠ 纪律提醒：" + warn.join("；") : "✓ 符合行权价与单笔 5% 纪律标准";
      $("#c-warn").className = "doc-note " + (warn.length ? "neg" : "pos");
    }
    ["#c-spot", "#c-strike", "#c-prem", "#c-qty"].forEach((id) => $(id).addEventListener("input", calcCSP));
    calcCSP();

    // 本地持久化 CSP 开仓清单
    const LS_KEY = "portfolio_csp_checks_v1";
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem(LS_KEY) || "{}"); } catch (_) {}
    function drawChecklist() {
      const list = D.manual.csp_checklist || [];
      $("#csp-chk").innerHTML = list.map((txt, i) => {
        const done = !!saved[i];
        return `
          <li class="chk-item ${done ? "done" : ""}">
            <input type="checkbox" data-idx="${i}" ${done ? "checked" : ""}>
            <span>${esc(txt)}</span>
          </li>`;
      }).join("");
      const doneCnt = list.filter((_, i) => saved[i]).length;
      $("#chk-progress").textContent = `${doneCnt} / ${list.length}`;
      $$("#csp-chk input").forEach((inp) => inp.addEventListener("change", () => {
        saved[inp.getAttribute("data-idx")] = inp.checked;
        try { localStorage.setItem(LS_KEY, JSON.stringify(saved)); } catch (_) {}
        drawChecklist();
      }));
    }
    $("#chk-clear").addEventListener("click", () => {
      saved = {};
      try { localStorage.removeItem(LS_KEY); } catch (_) {}
      drawChecklist();
    });
    drawChecklist();
  }

  // ======================== 6. 原表（Excel 10 页完整视图） ========================
  function renderSheets() {
    const sheets = D.sheets || [];
    if (!sheets.length) return;
    let activeIdx = 0;
    const hashName = decodeURIComponent((location.hash || "").replace(/^#/, ""));
    if (hashName) {
      const found = sheets.findIndex((s) => s.name === hashName);
      if (found >= 0) activeIdx = found;
    }

    const tabsEl = $("#xl-tabs");
    const outEl = $("#xl-out");
    const qEl = $("#xl-q");
    const fEl = $("#xl-formulas");
    const frzEl = $("#xl-freeze");
    const cmpEl = $("#xl-compact");
    let sortState = null; // { headerRow, col, dir: "desc" | "asc" }

    // 识别工作表中可排序的规整明细区块（未合并深色表头行 + 紧随的同列数数据行，自动避开合计行与合并汇总区）
    function findSortableBlocks(rows) {
      const blocks = new Map(); // headerIdx -> { start, end, cols }
      const stopRe = /^(合计|总计|小计|现金|说明|注[：:])/;
      const isDarkH = (c) => /(?:^| )(h|sh)(?: |$)/.test(c[1] || "");
      const isMetaRow = (row) => row.some((c) => /(?:^| )(t|h|sh)(?: |$)/.test(c[1] || ""));
      for (let i = 0; i < rows.length; i++) {
        const row = rows[i];
        if (!row || row.length < 5) continue;
        if (row.some((c) => (c[2] || 1) > 1 || (c[3] || 1) > 1)) continue;
        const hCnt = row.filter(isDarkH).length;
        if (hCnt < Math.max(4, Math.ceil(row.length * 0.6))) continue;
        let end = i;
        for (let j = i + 1; j < rows.length; j++) {
          const r = rows[j];
          if (!r || r.length !== row.length) break;
          if (r.some((c) => (c[2] || 1) > 1 || (c[3] || 1) > 1)) break;
          if (isMetaRow(r)) break;
          const firstTwo = `${(r[0][0] || "").trim()} ${(r[1] && r[1][0] || "").trim()}`.trim();
          if (stopRe.test((r[0][0] || "").trim()) || stopRe.test((r[1] && r[1][0] || "").trim()) || !firstTwo) break;
          end = j;
        }
        if (end - i >= 2) {
          blocks.set(i, { start: i + 1, end, cols: row.length });
          i = end;
        }
      }
      return blocks;
    }

    function xlSortKey(raw) {
      const s = String(raw == null ? "" : raw).trim();
      if (!s || s === "—" || s === "-" || s === "N/A") return { empty: true };
      if (s === "零成本") return { empty: false, num: 1e12 };
      const cleaned = s.replace(/[$,¥€£,%+\s]/g, "").replace(/股$/g, "");
      if (cleaned && /^[+-]?\d+(?:\.\d+)?$/.test(cleaned)) {
        const n = parseFloat(cleaned);
        if (Number.isFinite(n)) return { empty: false, num: n };
      }
      const dm = s.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$/);
      if (dm) return { empty: false, num: parseInt(dm[1], 10) * 10000 + parseInt(dm[2], 10) * 100 + parseInt(dm[3], 10) };
      const us = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
      if (us) return { empty: false, num: parseInt(us[3], 10) * 10000 + parseInt(us[1], 10) * 100 + parseInt(us[2], 10) };
      return { empty: false, str: s };
    }

    function applySort(rows, blocks, st) {
      if (!st || !blocks.has(st.headerRow)) return rows;
      const b = blocks.get(st.headerRow);
      const copy = rows.slice();
      const slice = copy.slice(b.start, b.end + 1);
      const mul = st.dir === "asc" ? 1 : -1;
      slice.sort((ra, rb) => {
        const ka = xlSortKey(ra[st.col] && ra[st.col][0]);
        const kb = xlSortKey(rb[st.col] && rb[st.col][0]);
        if (ka.empty && kb.empty) return 0;
        if (ka.empty) return 1;
        if (kb.empty) return -1;
        if (ka.num != null && kb.num != null) return (ka.num - kb.num) * mul;
        if (ka.num != null) return -1;
        if (kb.num != null) return 1;
        return String(ka.str || "").localeCompare(String(kb.str || ""), "zh-CN") * mul;
      });
      for (let k = 0; k < slice.length; k++) copy[b.start + k] = slice[k];
      return copy;
    }

    function renderTabs() {
      tabsEl.innerHTML = sheets.map((s, i) => `
        <button class="sheet-tab ${i === activeIdx ? "active" : ""}" data-sidx="${i}" type="button">
          ${esc(s.name)}<span class="st-dim">${s.rows_cnt}×${s.cols_cnt}</span>
        </button>`).join("");
      $$(".sheet-tab", tabsEl).forEach((b) => b.addEventListener("click", () => {
        activeIdx = parseInt(b.getAttribute("data-sidx"), 10);
        sortState = null;
        try { history.replaceState(null, "", "#" + encodeURIComponent(sheets[activeIdx].name)); } catch (_) {}
        renderTabs();
        drawTable();
        bindCsvLink();
      }));
    }

    function drawTable() {
      const s = sheets[activeIdx];
      const q = (qEl.value || "").trim().toLowerCase();
      const showF = fEl.checked;
      const freeze = frzEl.checked && s.cols_cnt >= 6;
      const compact = cmpEl.checked;
      let hitCount = 0;
      const blocks = findSortableBlocks(s.rows);
      const dispRows = applySort(s.rows, blocks, sortState);

      const trs = dispRows.map((row, rIdx) => {
        if (!row.length) {
          return `<tr class="xl-blank"><td colspan="${s.cols_cnt}"></td></tr>`;
        }
        const rowText = row.map((c) => (showF && c[4] ? c[4] : c[0])).join(" ").toLowerCase();
        const isHit = !!q && rowText.includes(q);
        if (isHit) hitCount += 1;
        // 搜索模式下仅保留表头/标题/分区行和命中行
        const isHeaderRow = row.some((c) => /(?:^| )(t|h|sh|s)(?: |$)/.test(c[1] || ""));
        if (q && !isHit && !isHeaderRow) return "";

        const isSortHeader = blocks.has(rIdx);
        let colCursor = 0;
        const canPin = freeze && row.length >= 3 && row[0][2] === 1;
        const tds = row.map((c, cIdx) => {
          const text = (showF && c[4]) ? c[4] : c[0];
          const codes = (c[1] || "").split(/\s+/).filter(Boolean).map((k) => "xl-" + k);
          if (c[4]) codes.push("xl-f");
          if (canPin && colCursor === 0) codes.push("xl-pin1");
          else if (canPin && colCursor === 1 && c[2] === 1) codes.push("xl-pin2");
          colCursor += c[2] || 1;
          const cs = c[2] > 1 ? ` colspan="${c[2]}"` : "";
          const rs = c[3] > 1 ? ` rowspan="${c[3]}"` : "";
          let sortAttrs = "";
          let iconHtml = "";
          if (isSortHeader) {
            const on = sortState && sortState.headerRow === rIdx && sortState.col === cIdx;
            codes.push("xl-sortable");
            if (on) codes.push("xl-sort-on");
            sortAttrs = ` data-shdr="${rIdx}" data-scol="${cIdx}"`;
            const arrow = on ? (sortState.dir === "desc" ? "↓" : "↑") : "⇅";
            iconHtml = `<span class="xl-sort-ic">${arrow}</span>`;
          }
          const tip = c[4]
            ? ` title="公式: ${esc(c[4])}"`
            : (isSortHeader ? ` title="点击按「${esc(text)}」排序（降序 / 升序 / 还原）"` : "");
          return `<td class="${codes.join(" ")}"${cs}${rs}${sortAttrs}${tip}>${esc(text)}${iconHtml}</td>`;
        }).join("");
        return `<tr class="${isHit ? "xl-hit" : ""}">${tds}</tr>`;
      }).join("");

      const tblCls = ["xl-table", compact ? "compact" : "", freeze ? "freeze-cols" : ""].filter(Boolean).join(" ");
      const prevTop = outEl.scrollTop;
      const prevLeft = outEl.scrollLeft;
      outEl.innerHTML = `<table class="${tblCls}"><tbody>${trs}</tbody></table>`;
      $$("td.xl-sortable", outEl).forEach((td) => td.addEventListener("click", () => {
        const hr = parseInt(td.getAttribute("data-shdr"), 10);
        const col = parseInt(td.getAttribute("data-scol"), 10);
        if (sortState && sortState.headerRow === hr && sortState.col === col) {
          sortState = sortState.dir === "desc" ? { headerRow: hr, col, dir: "asc" } : null;
        } else {
          sortState = { headerRow: hr, col, dir: "desc" };
        }
        drawTable();
      }));
      outEl.scrollTop = prevTop;
      outEl.scrollLeft = prevLeft;
      const liveTag = (D.meta.live_at && LIVE_SHEET_NAMES.has(s.name)) ? ` · 实时 ${D.meta.live_at}` : "";
      let sortTag = "";
      const unsortBtn = $("#xl-unsort");
      if (sortState && blocks.has(sortState.headerRow)) {
        const hCell = s.rows[sortState.headerRow][sortState.col];
        sortTag = ` · 排序: ${hCell ? hCell[0] : ""} ${sortState.dir === "desc" ? "↓" : "↑"}`;
        if (unsortBtn) unsortBtn.style.display = "";
      } else if (unsortBtn) {
        unsortBtn.style.display = "none";
      }
      $("#xl-meta").textContent = `${s.name} · ${s.rows_cnt} 行 × ${s.cols_cnt} 列` + (q ? ` · 命中 ${hitCount} 行` : "") + sortTag + liveTag;
    }

    const xlsxLink = $("#xl-xlsx");
    const csvLink = $("#xl-csv");
    let csvBlobUrl = null;
    let xlsxBlobUrl = null;

    function buildCsvText(s, showF) {
      const lines = s.rows.map((row) => {
        if (!row.length) return "";
        const cells = [];
        row.forEach((c) => {
          const val = String((showF && c[4]) ? c[4] : c[0]);
          cells.push('"' + val.replace(/"/g, '""') + '"');
          for (let k = 1; k < (c[2] || 1); k++) cells.push('""');
        });
        return cells.join(",");
      });
      return "\uFEFF" + lines.join("\r\n");
    }

    function bindXlsxLink() {
      if (!xlsxLink) return;
      if (!D.xlsx_b64) {
        xlsxLink.removeAttribute("href");
        return;
      }
      const filename = (D.meta && D.meta.workbook) || "投资执行表.xlsx";
      xlsxLink.download = filename;
      if (location.protocol === "file:") {
        xlsxLink.href = "data:application/vnd.openxmlformats-officedocument.spreadsheetml.sheet;base64," + D.xlsx_b64;
      } else {
        if (xlsxBlobUrl) URL.revokeObjectURL(xlsxBlobUrl);
        const bytes = b64ToBytes(D.xlsx_b64);
        xlsxBlobUrl = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
        xlsxLink.href = xlsxBlobUrl;
      }
    }

    function bindCsvLink() {
      if (!csvLink) return;
      const s = sheets[activeIdx];
      const csvText = buildCsvText(s, fEl.checked);
      csvLink.download = `${s.name}.csv`;
      if (location.protocol === "file:") {
        csvLink.href = "data:text/csv;charset=utf-8," + encodeURIComponent(csvText);
      } else {
        if (csvBlobUrl) URL.revokeObjectURL(csvBlobUrl);
        csvBlobUrl = URL.createObjectURL(new Blob([csvText], { type: "application/octet-stream" }));
        csvLink.href = csvBlobUrl;
      }
    }

    function copyTSV(btn) {
      const s = sheets[activeIdx];
      const showF = fEl.checked;
      const lines = s.rows.map((row) => {
        if (!row.length) return "";
        const cells = [];
        row.forEach((c) => {
          const val = String((showF && c[4]) ? c[4] : c[0]).replace(/\r?\n/g, " ").replace(/\t/g, " ");
          cells.push(val);
          for (let k = 1; k < (c[2] || 1); k++) cells.push("");
        });
        return cells.join("\t");
      });
      copyText(lines.join("\n"), btn, `已复制「${s.name}」整表（可直接粘贴进 Excel / WPS）`);
    }

    qEl.addEventListener("input", drawTable);
    [fEl, frzEl, cmpEl].forEach((el) => el.addEventListener("change", () => { drawTable(); bindCsvLink(); }));
    if (xlsxLink) {
      xlsxLink.addEventListener("click", () => {
        if (!D.xlsx_b64) showToast("当前数据包未包含原始 .xlsx 文件");
        else showToast(`已开始下载 ${xlsxLink.download}`);
      });
    }
    if (csvLink) {
      csvLink.addEventListener("click", () => {
        bindCsvLink();
        showToast(`已开始下载 ${csvLink.download}`);
      });
    }
    $("#xl-copy").addEventListener("click", (e) => copyTSV(e.currentTarget));
    const unsortEl = $("#xl-unsort");
    if (unsortEl) {
      unsortEl.addEventListener("click", () => {
        sortState = null;
        drawTable();
      });
    }
    $("#xl-reset").addEventListener("click", () => {
      qEl.value = "";
      fEl.checked = false;
      frzEl.checked = true;
      cmpEl.checked = true;
      sortState = null;
      drawTable();
      bindCsvLink();
    });

    bindXlsxLink();
    renderTabs();
    activeRedraw = () => {
      drawTable();
      bindCsvLink();
    };
    drawTable();
    bindCsvLink();
  }
  }
})();
