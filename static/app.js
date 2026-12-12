const $ = (id) => document.getElementById(id);
const ICON_CHECK = '<svg class="icon" viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>';
const ICON_COPY = '<svg class="icon" viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
const ICON_EXT = '<svg class="icon" viewBox="0 0 24 24"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>';
const ICON_SHIELD = '<svg class="icon" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>';

let domainsList = [];
let savedInboxes = [];
let selectedDomain = "";
let retentionHours = 24;
let scopeMessages = [];
let currentMessages = [];
let inboxScope = "current";
let inboxChipFilter = "all";
let selectedId = null;
let viewTab = "text";
let showRemoteImagesForId = null;
let addrModalFilter = "all";
let evtSource = null;
let fallbackTimer = null;
let timeTick = null;

function esc(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function showToast(msg, action = null) {
  const t = $("toast");
  clearTimeout(t._tid);
  t.textContent = "";
  t.classList.remove("toast-action");
  if (action && typeof action.onClick === "function") {
    t.classList.add("toast-action");
    const span = document.createElement("span");
    span.className = "toast-msg";
    span.textContent = msg;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "toast-btn";
    btn.textContent = action.label || "Buka";
    btn.addEventListener("click", () => {
      clearTimeout(t._tid);
      t.classList.add("hidden");
      action.onClick();
    });
    t.appendChild(span);
    t.appendChild(btn);
    t.classList.remove("hidden");
    t._tid = setTimeout(() => t.classList.add("hidden"), action.duration || 6500);
    return;
  }
  t.textContent = msg;
  t.classList.remove("hidden");
  t._tid = setTimeout(() => t.classList.add("hidden"), 2000);
}

function armOrConfirm(btn, label, onConfirm) {
  if (btn.dataset.armed === "1") {
    clearTimeout(btn._armTid);
    delete btn.dataset.armed;
    onConfirm();
    return;
  }
  btn.dataset.armed = "1";
  const prevHtml = btn.innerHTML;
  btn.classList.add("confirm-armed");
  btn.textContent = label || "Hapus?";
  showToast("Tap sekali lagi untuk konfirmasi hapus");
  btn._armTid = setTimeout(() => {
    delete btn.dataset.armed;
    btn.classList.remove("confirm-armed");
    btn.innerHTML = prevHtml;
  }, 3500);
}

async function copyText(text, label, btnEl) {
  await navigator.clipboard.writeText(text);
  showToast(`${label || "Teks"} disalin`);
  if (btnEl) {
    const prev = btnEl.innerHTML;
    btnEl.classList.add("success");
    btnEl.innerHTML = `${ICON_CHECK}<span>Copied</span>`;
    setTimeout(() => {
      btnEl.classList.remove("success");
      btnEl.innerHTML = prev;
    }, 1400);
  }
}

function relTime(ts) {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (diff < 10) return "Just now";
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  return `${Math.floor(diff / 3600)}h ago`;
}

const RETENTION_PRESETS = [
  { hours: 24, label: "1 Hari", short: "1 Hari", tag: "24 jam", desc: "Cocok untuk OTP sekali pakai" },
  { hours: 168, label: "1 Minggu", short: "7 Hari", tag: "7 hari", desc: "Cocok untuk akun trial & verifikasi susulan" },
  { hours: 720, label: "1 Bulan", short: "30 Hari", tag: "30 hari", desc: "Simpan riwayat OTP & email lebih lama" },
];

function getRetentionMeta(hours) {
  return RETENTION_PRESETS.find((p) => p.hours === hours) || RETENTION_PRESETS[0];
}

function renderRetentionBadge() {
  const meta = getRetentionMeta(retentionHours);
  if ($("retFullLabel")) $("retFullLabel").textContent = `Auto-hapus ${meta.label}`;
  if ($("retShortLabel")) $("retShortLabel").textContent = meta.short;
}

async function refreshSettings() {
  const data = await api("/api/settings");
  retentionHours = data.retention_hours || 24;
  renderRetentionBadge();
}

function ttlRemaining(expTs) {
  const rem = Math.max(0, expTs - Math.floor(Date.now() / 1000));
  const days = Math.floor(rem / 86400);
  const hours = Math.floor((rem % 86400) / 3600);
  const mins = Math.floor((rem % 3600) / 60);
  if (days > 0) return `${days} hari ${hours}j`;
  return `${hours}j ${mins}m`;
}

function fmtUptime(sec) {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return h > 0 ? `${h}h ${m}m` : `${m}m ${sec % 60}s`;
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
  });
  if (res.status === 401) {
    showLogin();
    throw new Error("Unauthorized");
  }
  if (!res.ok) {
    let detail = "";
    try { detail = (await res.json()).detail || ""; } catch { detail = await res.text(); }
    throw new Error(detail || `HTTP ${res.status}`);
  }
  return res.json();
}

function showLogin() {
  if (evtSource) { evtSource.close(); evtSource = null; }
  if (fallbackTimer) clearInterval(fallbackTimer);
  if (timeTick) clearInterval(timeTick);
  closeModal();
  document.title = "CFMail.app — Unlock";
  $("appView").classList.add("hidden");
  $("loginView").classList.remove("hidden");
}

function renderDomainControls() {
  const lbl = $("domainPickerLabel");
  if (lbl) lbl.textContent = selectedDomain ? `@${selectedDomain}` : "Pilih domain";
}

function syncActiveAddressUI(email) {
  const clean = (email || "").trim();
  const el = $("activeEmail");
  if (el) {
    el.value = clean;
    el.placeholder = selectedDomain ? `Klik Generate untuk @${selectedDomain}` : "Pilih atau generate alamat";
  }
  $("copyEmailBtn").disabled = !clean;
}

window.pickDomain = async function(d) {
  if (d === selectedDomain && !$("activeEmail").value.trim()) return;
  selectedDomain = d;
  localStorage.removeItem("cfmail_active_email");
  syncActiveAddressUI("");
  inboxScope = "current";
  inboxChipFilter = "all";
  closeInboxDrawer();
  syncInboxControlsUI();
  selectedId = null;
  $("desk").classList.remove("mobile-detail");
  renderDomainControls();
  renderRecentStrip();
  renderEmptyDetail();
  await loadMessages();
};

function openInboxDrawer() {
  $("inboxDrawer")?.classList.remove("hidden");
  $("inboxDrawerBackdrop")?.classList.remove("hidden");
  $("inboxMenuBtn")?.setAttribute("aria-expanded", "true");
}

function closeInboxDrawer() {
  $("inboxDrawer")?.classList.add("hidden");
  $("inboxDrawerBackdrop")?.classList.add("hidden");
  $("inboxMenuBtn")?.setAttribute("aria-expanded", "false");
}

function syncInboxControlsUI() {
  const input = $("searchInput");
  if (input) {
    input.placeholder = inboxScope === "all" ? "Cari di Semua Kotak Masuk..." : "Cari di Utama...";
  }
  const tag = $("inboxScopeTag");
  if (tag) {
    const filterNames = { unread: "Belum Dibaca ✕", otp: "OTP ✕", link: "Link ✕" };
    if (filterNames[inboxChipFilter]) {
      tag.textContent = filterNames[inboxChipFilter];
      tag.classList.add("active");
      tag.classList.remove("hidden");
    } else if (inboxScope === "all") {
      tag.textContent = "Semua ✕";
      tag.classList.add("active");
      tag.classList.remove("hidden");
    } else {
      tag.textContent = "";
      tag.classList.remove("active");
      tag.classList.add("hidden");
    }
  }
  document.querySelectorAll("#inboxDrawer [data-gd-scope]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.gdScope === inboxScope && inboxChipFilter === "all");
  });
  document.querySelectorAll("#inboxDrawer [data-gd-filter]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.gdFilter === inboxChipFilter);
  });
}

function syncUnreadIndicators() {
  const active = $("activeEmail").value.trim();
  const totalUnread = savedInboxes.reduce((sum, x) => sum + (x.unread_count || 0), 0);
  const otherUnreadList = savedInboxes.filter((x) => x.email !== active && (x.unread_count || 0) > 0);
  const otherUnread = otherUnreadList.reduce((sum, x) => sum + (x.unread_count || 0), 0);
  const activeBox = savedInboxes.find((x) => x.email === active);

  const dot = $("addrUnreadDot");
  if (dot) dot.classList.toggle("hidden", totalUnread <= 0);

  const menuDot = $("inboxMenuDot");
  if (menuDot) menuDot.classList.toggle("hidden", otherUnread <= 0);

  const totalMsgs = savedInboxes.reduce((sum, x) => sum + (x.msg_count || 0), 0);
  const activeMsgs = activeBox ? (activeBox.msg_count || 0) : 0;
  const activeUnread = activeBox ? (activeBox.unread_count || 0) : 0;

  const curCnt = $("gdCurrentCnt");
  if (curCnt) {
    if (activeUnread > 0) {
      curCnt.className = "gd-pill";
      curCnt.textContent = `${activeUnread} baru`;
    } else if (activeMsgs > 0) {
      curCnt.className = "gd-cnt";
      curCnt.textContent = String(activeMsgs);
    } else {
      curCnt.className = "gd-cnt hidden";
      curCnt.textContent = "";
    }
  }

  const allBadge = $("gdAllBadge");
  if (allBadge) {
    if (totalUnread > 0) {
      allBadge.className = "gd-pill";
      allBadge.textContent = `${totalUnread} baru`;
    } else if (totalMsgs > 0) {
      allBadge.className = "gd-cnt";
      allBadge.textContent = String(totalMsgs);
    } else {
      allBadge.className = "gd-cnt hidden";
      allBadge.textContent = "";
    }
  }

  const gdUnread = $("gdUnreadCnt");
  if (gdUnread) {
    if (totalUnread > 0) {
      gdUnread.className = "gd-pill";
      gdUnread.textContent = `${totalUnread} baru`;
    } else {
      gdUnread.className = "gd-cnt hidden";
      gdUnread.textContent = "";
    }
  }

  const readAllBtn = $("markAllReadBtn");
  if (readAllBtn) readAllBtn.classList.toggle("hidden", totalUnread <= 0);
  const gdReadSep = $("gdReadAllSep");
  const gdReadBtn = $("gdMarkAllReadBtn");
  const gdReadCnt = $("gdReadAllCnt");
  if (gdReadSep) gdReadSep.classList.toggle("hidden", totalUnread <= 0);
  if (gdReadBtn) gdReadBtn.classList.toggle("hidden", totalUnread <= 0);
  if (gdReadCnt) gdReadCnt.textContent = totalUnread > 0 ? String(totalUnread) : "";

  // Conditional Smart Alert Strip: ONLY shown when viewing Email Ini & another address has unread mail
  const bar = $("otherUnreadBar");
  const barText = $("otherUnreadText");
  const barBtn = $("otherUnreadOpenBtn");
  if (bar && barText && barBtn) {
    if (inboxScope === "current" && otherUnread > 0) {
      bar.classList.remove("hidden");
      if (otherUnreadList.length === 1) {
        const target = otherUnreadList[0];
        barText.innerHTML = `<b>${target.unread_count} baru</b> di <span class="mono">${esc(target.email)}</span>`;
        barBtn.textContent = "Buka →";
        barBtn.dataset.mode = "single";
        barBtn.dataset.email = target.email;
      } else {
        barText.innerHTML = `<b>${otherUnread} baru</b> di <b>${otherUnreadList.length} alamat lain</b>`;
        barBtn.textContent = "Lihat →";
        barBtn.dataset.mode = "all";
        delete barBtn.dataset.email;
      }
    } else {
      bar.classList.add("hidden");
    }
  }

  document.title = totalUnread > 0 ? `(${totalUnread}) CFMail.app` : "CFMail.app — OTP Workspace";
}

async function markAllRead() {
  const btn = $("markAllReadBtn");
  const gdBtn = $("gdMarkAllReadBtn");
  if (btn) btn.disabled = true;
  if (gdBtn) gdBtn.disabled = true;
  try {
    const res = await api("/api/messages/read-all", {
      method: "POST",
      body: JSON.stringify({}),
    });
    closeInboxDrawer();
    await Promise.all([loadMessages(), refreshInboxes()]);
    const n = res.updated || 0;
    showToast(n > 0 ? `${n} email ditandai telah dibaca` : "Semua email sudah dibaca");
  } catch (err) {
    showToast(err.message);
  } finally {
    if (btn) btn.disabled = false;
    if (gdBtn) gdBtn.disabled = false;
  }
}

function buildAddressChipHtml(item, active) {
  return `
    <span class="recent-chip ${item.email === active ? "active" : ""} ${item.unread_count > 0 ? "has-unread" : ""}" data-email="${esc(item.email)}">
      ${item.unread_count > 0 ? '<span class="chip-unread-dot" title="Belum dibaca"></span>' : ""}
      <span>${esc(item.email)}</span>
      ${item.msg_count > 0 ? `<span class="chip-cnt">${item.msg_count}</span>` : ""}
    </span>
  `;
}

function bindAddressChipClicks(container) {
  if (!container) return;
  container.querySelectorAll(".recent-chip").forEach((el) => {
    el.addEventListener("click", () => switchEmail(el.dataset.email));
  });
}

function bindHorizontalWheel(el) {
  if (!el) return;
  el.addEventListener("wheel", (e) => {
    if (el.scrollWidth <= el.clientWidth) return;
    if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
      e.preventDefault();
      el.scrollLeft += e.deltaY;
    }
  }, { passive: false });
}

function renderRecentStrip() {
  const active = $("activeEmail").value.trim();
  const addrCount = $("addrCount");
  if (addrCount) addrCount.textContent = savedInboxes.length;
  syncUnreadIndicators();

  const pinnedRow = $("pinnedRow");
  const pinnedChips = $("pinnedChips");
  const recentRow = $("recentRow");
  const recentChips = $("recentChips");

  const pinned = savedInboxes.filter((x) => x.pinned);
  const regular = savedInboxes.filter((x) => !x.pinned);

  // Row 2: Dedicated Pinned Strip (only visible when >= 1 address is pinned)
  if (pinnedRow && pinnedChips) {
    if (pinned.length > 0) {
      pinnedRow.classList.remove("hidden");
      pinnedChips.innerHTML = pinned.map((item) => buildAddressChipHtml(item, active)).join("");
      bindAddressChipClicks(pinnedChips);
    } else {
      pinnedRow.classList.add("hidden");
      pinnedChips.innerHTML = "";
    }
  }

  // Row 3: Alamat (N) button + 5 newest non-pinned addresses (smooth horizontal scroll)
  if (!recentRow || !recentChips) return;
  if (!savedInboxes.length) {
    recentRow.classList.add("hidden");
    recentChips.innerHTML = "";
    return;
  }
  recentRow.classList.remove("hidden");
  if (!regular.length) {
    recentChips.innerHTML = `<span class="recent-empty-hint">Semua alamat di-pin</span>`;
    return;
  }
  let visible = regular.slice(0, 5);
  if (active && !visible.some((x) => x.email === active)) {
    const activeRegular = regular.find((x) => x.email === active);
    if (activeRegular) {
      visible = [...regular.slice(0, 4), activeRegular];
    }
  }
  recentChips.innerHTML = visible.map((item) => buildAddressChipHtml(item, active)).join("");
  bindAddressChipClicks(recentChips);
}

async function refreshInboxes() {
  const data = await api("/api/inboxes?limit=200");
  savedInboxes = data.inboxes || [];
  renderRecentStrip();
}

window.switchEmail = async function(email) {
  const dom = email.split("@")[1];
  if (domainsList.includes(dom)) {
    selectedDomain = dom;
    renderDomainControls();
  }
  syncActiveAddressUI(email);
  localStorage.setItem("cfmail_active_email", email);
  inboxScope = "current";
  inboxChipFilter = "all";
  closeInboxDrawer();
  syncInboxControlsUI();
  renderRecentStrip();
  $("desk").classList.remove("mobile-detail");
  await loadMessages();
};

async function refreshDomains() {
  const { domains } = await api("/api/domains");
  domainsList = domains || [];
  if (!domainsList.includes(selectedDomain)) {
    selectedDomain = domainsList[0] || "";
  }
  renderDomainControls();
}

function connectSSE() {
  if (evtSource) evtSource.close();
  evtSource = new EventSource("/api/events");
  evtSource.addEventListener("ready", () => {
    $("livePill").className = "live-chip";
    $("sseLabel").textContent = "Live";
  });
  evtSource.addEventListener("message", async (e) => {
    const data = JSON.parse(e.data);
    const label = data.otp_code
      ? `OTP ${data.otp_code} • ${data.recipient}`
      : (data.magic_link ? `Magic Link • ${data.recipient}` : `Email baru • ${data.recipient}`);
    showToast(label, {
      label: "Buka →",
      duration: 6500,
      onClick: async () => {
        if (data.recipient) await switchEmail(data.recipient);
        if (data.id) await selectMsg(data.id);
      },
    });
    await Promise.all([loadMessages(), refreshInboxes()]);
  });
  evtSource.onerror = async () => {
    $("livePill").className = "live-chip warn";
    $("sseLabel").textContent = "Reconnecting";
    try { await api("/api/auth/check"); } catch {}
  };
}

async function initApp() {
  $("loginView").classList.add("hidden");
  $("appView").classList.remove("hidden");
  inboxScope = "current";
  inboxChipFilter = "all";
  closeInboxDrawer();
  syncInboxControlsUI();
  await Promise.all([refreshDomains(), refreshInboxes(), refreshSettings()]);

  const saved = (localStorage.getItem("cfmail_active_email") || localStorage.getItem("cfmail_active_email"));
  if (saved && savedInboxes.some((x) => x.email === saved)) {
    selectedDomain = saved.split("@")[1];
    renderDomainControls();
    syncActiveAddressUI(saved);
    renderRecentStrip();
  } else if (savedInboxes.length) {
    const first = savedInboxes[0].email;
    selectedDomain = first.split("@")[1];
    renderDomainControls();
    syncActiveAddressUI(first);
    localStorage.setItem("cfmail_active_email", first);
    renderRecentStrip();
  } else if (domainsList.length) {
    await generateEmail();
  }
  renderEmptyDetail();
  await loadMessages();
  connectSSE();

  if (fallbackTimer) clearInterval(fallbackTimer);
  fallbackTimer = setInterval(() => { loadMessages(); refreshInboxes(); }, 15000);
  if (timeTick) clearInterval(timeTick);
  timeTick = setInterval(renderMessageList, 30000);
}

async function generateEmail() {
  const domain = selectedDomain || domainsList[0];
  const prefix = $("prefixInput").value.trim() || null;
  const data = await api("/api/inboxes", {
    method: "POST",
    body: JSON.stringify({ domain, prefix }),
  });
  syncActiveAddressUI(data.email);
  localStorage.setItem("cfmail_active_email", data.email);
  inboxScope = "current";
  inboxChipFilter = "all";
  closeInboxDrawer();
  syncInboxControlsUI();
  await refreshInboxes();
  $("desk").classList.remove("mobile-detail");
  await loadMessages();
  showToast(`Generated: ${data.email}`);
}

function applyInboxChipFilter() {
  const otpCnt = scopeMessages.filter((m) => Boolean(m.otp_code)).length;
  const linkCnt = scopeMessages.filter((m) => Boolean(m.magic_link)).length;
  const gdOtp = $("gdOtpCnt");
  if (gdOtp) {
    gdOtp.textContent = otpCnt > 0 ? String(otpCnt) : "";
    gdOtp.classList.toggle("hidden", otpCnt <= 0);
  }
  const gdLink = $("gdLinkCnt");
  if (gdLink) {
    gdLink.textContent = linkCnt > 0 ? String(linkCnt) : "";
    gdLink.classList.toggle("hidden", linkCnt <= 0);
  }
  currentMessages = scopeMessages.filter((m) => {
    if (inboxChipFilter === "unread") return !m.is_read;
    if (inboxChipFilter === "otp") return Boolean(m.otp_code);
    if (inboxChipFilter === "link") return Boolean(m.magic_link);
    return true;
  });
  renderMessageList();
}

function renderMessageList() {
  $("msgCount").textContent = currentMessages.length;

  const list = $("msgList");
  const activeEmail = $("activeEmail").value.trim();
  if (inboxScope === "current" && !activeEmail) {
    list.innerHTML = `<div class="empty-state"><div>Domain <span class="mono" style="color:var(--accent-fg)">@${esc(selectedDomain)}</span> dipilih.</div><div style="font-size:12px">Klik <b>Generate</b> untuk membuat alamat baru, atau buka <b>Semua Kotak Masuk</b>.</div></div>`;
    return;
  }
  if (!currentMessages.length) {
    const emptyMap = {
      unread: ["Semua email sudah dibaca.", "Email baru yang masuk akan muncul otomatis di sini secara real-time."],
      otp: ["Belum ada email kode OTP.", "Email berisi kode verifikasi otomatis ditandai dan muncul di filter ini."],
      link: ["Belum ada email Magic Link.", "Email berisi tautan login/verifikasi otomatis muncul di filter ini."],
    };
    if (emptyMap[inboxChipFilter]) {
      const [h, sub] = emptyMap[inboxChipFilter];
      list.innerHTML = `<div class="empty-state"><div>${h}</div><div style="font-size:12px">${sub}</div></div>`;
      return;
    }
    list.innerHTML = `<div class="empty-state"><div>Belum ada email masuk.</div><div style="font-size:12px">Kirim OTP atau link ke alamat di Cloudflare Mail.app, email muncul otomatis real-time.</div></div>`;
    return;
  }

  list.innerHTML = currentMessages.map((m) => `
    <div class="msg-item ${m.id === selectedId ? "active" : ""} ${!m.is_read ? "unread" : ""}" onclick="selectMsg(${m.id})">
      <div class="msg-top">
        <span class="msg-sender">
          ${!m.is_read ? '<span class="unread-dot"></span>' : ""}
          ${esc(m.sender)}
        </span>
        <span title="${new Date(m.received_at * 1000).toLocaleString()}">${relTime(m.received_at)}</span>
      </div>
      <div class="msg-sub">${esc(m.subject || "(Tanpa Subjek)")}</div>
      <div class="msg-foot">
        <span class="msg-recip">${esc(m.recipient)}</span>
        ${m.otp_code
          ? `<span class="otp-pill" onclick="event.stopPropagation();copyText('${esc(m.otp_code)}','OTP')">${esc(m.otp_code)}</span>`
          : (m.magic_link ? `<span class="otp-pill magic-pill">LINK</span>` : "")}
      </div>
    </div>
  `).join("");
}

async function loadMessages() {
  const params = new URLSearchParams();
  params.set("limit", "100");
  const email = $("activeEmail").value.trim();
  const q = $("searchInput").value.trim();
  if (inboxScope === "current") {
    if (!email) {
      scopeMessages = [];
      applyInboxChipFilter();
      return;
    }
    params.set("to", email);
  }
  if (q) params.set("q", q);

  const data = await api("/api/messages?" + params.toString());
  scopeMessages = data.messages || [];
  applyInboxChipFilter();
}

function renderEmptyDetail() {
  const meta = getRetentionMeta(retentionHours);
  $("viewerTitle").textContent = "MailViewer.app";
  $("detailPane").innerHTML = `
    <div class="empty-state">
      <div class="emblem" style="width:46px;height:46px;border-radius:14px">
        <svg class="icon" style="width:22px;height:22px" viewBox="0 0 24 24"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>
      </div>
      <div style="font-size:15px;font-weight:600;color:var(--text)">Pilih email di Inbox.app</div>
      <div style="font-size:12.5px;max-width:440px;color:var(--text-sec)">Mode Strict aktif — alamat & email otomatis terhapus setelah ${esc(meta.label.toLowerCase())} (Pin ★ agar permanen). Semua isi terenkripsi AES-256-GCM.</div>
    </div>
  `;
}

function formatMagicPreview(url) {
  try {
    const u = new URL(url);
    const path = (u.pathname || "").replace(/\/+$/, "");
    const raw = u.host + (path && path !== "/" ? path : "");
    return raw.length > 48 ? raw.slice(0, 45) + "..." : raw;
  } catch {
    return url.length > 48 ? url.slice(0, 45) + "..." : url;
  }
}

function renderLinkifiedText(container, text) {
  container.textContent = "";
  const urlRe = /https?:\/\/[^\s<>"')\]]+/gi;
  let last = 0;
  let m;
  while ((m = urlRe.exec(text)) !== null) {
    if (m.index > last) {
      container.appendChild(document.createTextNode(text.slice(last, m.index)));
    }
    let rawUrl = m[0];
    let trail = "";
    const trailMatch = rawUrl.match(/[.,;:!?]+$/);
    if (trailMatch) {
      trail = trailMatch[0];
      rawUrl = rawUrl.slice(0, -trail.length);
    }
    const a = document.createElement("a");
    a.className = "body-link";
    a.href = rawUrl;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = rawUrl;
    container.appendChild(a);
    if (trail) container.appendChild(document.createTextNode(trail));
    last = m.index + m[0].length;
  }
  if (last < text.length) {
    container.appendChild(document.createTextNode(text.slice(last)));
  }
}

function buildHtmlSrcdoc(rawHtml, loadExternal) {
  let headExtra = "";
  const doc = new DOMParser().parseFromString(rawHtml || "", "text/html");
  if (loadExternal) {
    doc.querySelectorAll("img[data-cfmail-src]").forEach((img) => {
      const realSrc = img.getAttribute("data-cfmail-src") || "";
      if (/^https?:\/\//i.test(realSrc)) {
        img.setAttribute("src", realSrc);
      }
    });
  }
  doc.querySelectorAll("style").forEach((st) => {
    headExtra += `<style>${st.textContent || ""}</style>`;
    st.remove();
  });
  const bodyHtml = doc.body.innerHTML;
  const baseCss = `html,body{margin:0;padding:0;background:#ffffff;color:#0f172a;}body{padding:16px;font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",Roboto,sans-serif;font-size:14px;line-height:1.58;}a{color:#2563eb;}`;
  const guardCss = `*{box-sizing:border-box;max-width:100%;}html,body{overflow-x:hidden!important;overflow-wrap:break-word;word-break:break-word;}table{max-width:100%!important;border-collapse:collapse;}td,th{word-break:break-word;}img{max-width:100%!important;height:auto!important;}img:where(:not([width]):not([style*="width"]):not([class])){max-width:min(100%,240px)!important;max-height:160px!important;width:auto!important;height:auto!important;}img[src*="favicon" i],img[src*="icon" i],img[data-cfmail-src*="favicon" i],img[data-cfmail-src*="icon" i]{max-width:56px!important;max-height:56px!important;width:auto!important;height:auto!important;}`;
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><base target="_blank"><style>${baseCss}</style>${headExtra}<style>${guardCss}</style></head><body>${bodyHtml}</body></html>`;
}

window.selectMsg = async function(id) {
  if (selectedId !== id) showRemoteImagesForId = null;
  selectedId = id;
  $("desk").classList.add("mobile-detail");
  const m = await api(`/api/messages/${id}`);
  renderDetail(m);
  await Promise.all([loadMessages(), refreshInboxes()]);
};

function renderDetail(m) {
  $("viewerTitle").textContent = `MailViewer.app — ${m.sender}`;
  const initial = esc((m.sender || "?")[0].toUpperCase());
  const otpStrip = m.otp_code ? `
    <div class="otp-strip">
      <div>
        <div class="strip-label">Extracted OTP</div>
        <div class="otp-digits">${esc(m.otp_code)}</div>
      </div>
      <button class="os-btn pri" onclick="copyText('${esc(m.otp_code)}','OTP',this)">${ICON_COPY}<span>Copy OTP</span></button>
    </div>
  ` : "";

  const magicStrip = m.magic_link ? `
    <div class="magic-strip">
      <div class="magic-info">
        <div class="strip-label">Magic Link Terdeteksi</div>
        <div class="magic-url" title="${esc(m.magic_link)}">${esc(formatMagicPreview(m.magic_link))}</div>
      </div>
      <div class="magic-actions">
        <a class="os-btn pri magic-open-btn" href="${esc(m.magic_link)}" target="_blank" rel="noopener noreferrer">${ICON_EXT}<span>Buka Link</span></a>
        <button type="button" id="copyMagicBtn" class="os-btn">${ICON_COPY}<span>Copy</span></button>
      </div>
    </div>
  ` : "";

  const extraLinks = (m.links || []).filter((l) => l !== m.magic_link);
  const linksBlock = extraLinks.length ? `
    <div class="links-section">
      <div class="links-title">${m.magic_link ? "Link lainnya" : "Tautan dalam email"}</div>
      <div class="links-wrap">
        ${extraLinks.map((l) => `<a class="link-chip" href="${esc(l)}" target="_blank" rel="noopener noreferrer">${esc(l)}</a>`).join("")}
      </div>
    </div>
  ` : "";

  $("detailPane").innerHTML = `
    <div class="detail-head">
      <div class="sender-block">
        <div class="avatar">${initial}</div>
        <div class="sender-info">
          <div class="detail-subject">${esc(m.subject || "(Tanpa Subjek)")}</div>
          <div class="detail-meta-line">
            <span class="detail-from">${esc(m.sender)}</span>
            <span class="detail-time">${new Date(m.received_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>
          </div>
          <div class="detail-to">To: <span class="mono">${esc(m.recipient)}</span></div>
        </div>
      </div>

      <div class="sec-badges">
        <span class="sec-badge">AES-256-GCM</span>
        <span class="sec-badge">Pixel Guard</span>
        <span class="sec-badge">Hapus dalam ${ttlRemaining(m.expires_at)}</span>
      </div>

      <div class="detail-toolbar">
        <div class="seg-tabs">
          <button class="${viewTab === "text" ? "active" : ""}" onclick="setTab('text', ${m.id})">Text</button>
          ${m.html_body ? `<button class="${viewTab === "html" ? "active" : ""}" onclick="setTab('html', ${m.id})">HTML</button>` : ""}
          <button class="${viewTab === "meta" ? "active" : ""}" onclick="setTab('meta', ${m.id})">JSON</button>
        </div>
        <button class="os-btn danger detail-del-btn" onclick="delMsg(${m.id}, this)">Delete</button>
      </div>
    </div>
    ${otpStrip}
    ${magicStrip}
    <div id="bodySlot"></div>
    ${linksBlock}
  `;

  if (m.magic_link) {
    const copyMagicBtn = $("copyMagicBtn");
    if (copyMagicBtn) {
      copyMagicBtn.addEventListener("click", () => copyText(m.magic_link, "Magic Link", copyMagicBtn));
    }
  }

  const slot = $("bodySlot");
  if (viewTab === "html" && m.html_body) {
    const imgsLoaded = showRemoteImagesForId === m.id;
    if (m.blocked_images > 0) {
      const bar = document.createElement("div");
      bar.className = "img-guard-bar";
      bar.innerHTML = `
        <div class="img-guard-text">
          ${ICON_SHIELD}
          <span>${imgsLoaded ? `${m.blocked_images} gambar eksternal ditampilkan (no-referrer)` : `Pixel Guard memblokir ${m.blocked_images} gambar eksternal`}</span>
        </div>
        <button type="button" class="os-btn img-guard-btn">${imgsLoaded ? "Sembunyikan" : "Tampilkan Gambar"}</button>
      `;
      bar.querySelector("button").addEventListener("click", () => {
        showRemoteImagesForId = imgsLoaded ? null : m.id;
        renderDetail(m);
      });
      slot.appendChild(bar);
    }
    const iframe = document.createElement("iframe");
    iframe.className = "body-iframe";
    iframe.setAttribute("sandbox", "allow-popups allow-popups-to-escape-sandbox");
    iframe.srcdoc = buildHtmlSrcdoc(m.html_body, imgsLoaded);
    slot.appendChild(iframe);
  } else if (viewTab === "meta") {
    const pre = document.createElement("pre");
    pre.className = "body-pre";
    pre.textContent = JSON.stringify({
      id: m.id,
      sender: m.sender,
      recipient: m.recipient,
      domain: m.domain,
      subject: m.subject,
      otp_code: m.otp_code,
      magic_link: m.magic_link,
      blocked_images: m.blocked_images || 0,
      links: m.links,
      received_at: new Date(m.received_at * 1000).toISOString(),
      expires_at: new Date(m.expires_at * 1000).toISOString(),
    }, null, 2);
    slot.appendChild(pre);
  } else {
    const pre = document.createElement("pre");
    pre.className = "body-pre";
    renderLinkifiedText(pre, m.text_body || "(Isi email kosong)");
    slot.appendChild(pre);
  }
}

window.setTab = async function(tab, id) {
  viewTab = tab;
  const m = await api(`/api/messages/${id}`);
  renderDetail(m);
};

window.delMsg = function(id, btnEl) {
  const run = async () => {
    await api(`/api/messages/${id}`, { method: "DELETE" });
    if (selectedId === id) {
      selectedId = null;
      $("desk").classList.remove("mobile-detail");
      renderEmptyDetail();
    }
    showToast("Email dihapus");
    await Promise.all([loadMessages(), refreshInboxes()]);
  };
  if (btnEl) armOrConfirm(btnEl, "Yakin Hapus?", run);
  else run();
};

/* ---------- FLOATING OS MODALS (Domains / API / Monitor) ---------- */

function openModal(title, html) {
  if (document.activeElement && typeof document.activeElement.blur === "function") {
    document.activeElement.blur();
  }
  $("modalTitle").textContent = title;
  $("modalBody").innerHTML = html;
  $("modalOverlay").classList.remove("hidden");
}

function closeModal() {
  $("modalOverlay").classList.add("hidden");
}

function openDomainPickerModal() {
  openModal(`SelectDomain.app (${domainsList.length})`, `
    <div class="search-wrap" style="padding:2px 10px">
      <svg class="icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
      <input id="domPickSearch" type="search" placeholder="Cari domain..." />
    </div>
    <div id="domPickList" class="addr-list"></div>
    <button type="button" id="domPickManageBtn" class="os-btn full">+ Kelola / Tambah Domain</button>
  `);

  const counts = {};
  savedInboxes.forEach((x) => { counts[x.domain] = (counts[x.domain] || 0) + 1; });

  const renderRows = () => {
    const q = ($("domPickSearch")?.value || "").trim().toLowerCase();
    const list = domainsList.filter((d) => !q || d.toLowerCase().includes(q));
    const box = $("domPickList");
    if (!list.length) {
      box.innerHTML = `<div style="text-align:center;color:var(--text-muted);padding:20px 10px;font-size:12.5px">Domain tidak ditemukan.</div>`;
      return;
    }
    box.innerHTML = list.map((d) => `
      <div class="addr-item ${d === selectedDomain ? "active" : ""}" data-dom="${esc(d)}">
        <div class="addr-main">
          <div class="addr-email">@${esc(d)}</div>
          <div class="addr-sub">${counts[d] ? `${counts[d]} alamat aktif` : "Siap dipakai"}</div>
        </div>
        ${d === selectedDomain ? '<span class="dom-pick-check">✓ Aktif</span>' : ""}
      </div>
    `).join("");
    box.querySelectorAll(".addr-item").forEach((row) => {
      row.addEventListener("click", async () => {
        const d = row.dataset.dom;
        closeModal();
        await pickDomain(d);
      });
    });
  };

  renderRows();
  $("domPickSearch")?.addEventListener("input", renderRows);
  $("domPickManageBtn")?.addEventListener("click", openDomainsModal);
}

async function openAddressesModal() {
  await refreshInboxes();
  const unreadAddrs = savedInboxes.filter((x) => x.unread_count > 0).length;
  const pinnedAddrs = savedInboxes.filter((x) => x.pinned).length;
  openModal(`Addresses.app (${savedInboxes.length})`, `
    <div class="search-wrap" style="padding:2px 10px">
      <svg class="icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
      <input id="addrSearchInput" type="search" placeholder="Cari alamat atau domain..." />
    </div>
    <div class="addr-filter-row">
      <button type="button" class="addr-fbtn ${addrModalFilter === "all" ? "active" : ""}" data-af="all">Semua (${savedInboxes.length})</button>
      <button type="button" class="addr-fbtn ${addrModalFilter === "unread" ? "active" : ""}" data-af="unread">Belum Dibaca${unreadAddrs > 0 ? ` (${unreadAddrs})` : ""}</button>
      <button type="button" class="addr-fbtn ${addrModalFilter === "pinned" ? "active" : ""}" data-af="pinned">Pinned ★${pinnedAddrs > 0 ? ` (${pinnedAddrs})` : ""}</button>
      <button type="button" class="addr-fbtn ${addrModalFilter === "has_mail" ? "active" : ""}" data-af="has_mail">Ada Email</button>
    </div>
    <div id="addrModalList" class="addr-list"></div>
    ${pinnedAddrs === 0 ? `<div style="font-size:11.5px;color:var(--text-muted);text-align:center">Tip: Klik ★ untuk menyematkan alamat favorit di layar utama.</div>` : ""}
  `);

  const renderModalRows = () => {
    const q = ($("addrSearchInput")?.value || "").trim().toLowerCase();
    const active = $("activeEmail").value.trim();
    const filtered = savedInboxes.filter((item) => {
      if (addrModalFilter === "unread" && item.unread_count <= 0) return false;
      if (addrModalFilter === "pinned" && !item.pinned) return false;
      if (addrModalFilter === "has_mail" && item.msg_count <= 0) return false;
      if (q && !item.email.toLowerCase().includes(q)) return false;
      return true;
    });

    const box = $("addrModalList");
    if (!filtered.length) {
      box.innerHTML = `<div style="text-align:center;color:var(--text-muted);padding:24px 10px;font-size:12.5px">Tidak ada alamat yang cocok.</div>`;
      return;
    }

    box.innerHTML = filtered.map((item) => `
      <div class="addr-item ${item.email === active ? "active" : ""}" data-email="${esc(item.email)}">
        <div class="addr-main">
          <div class="addr-email">${esc(item.email)}</div>
          <div class="addr-sub">
            ${item.pinned ? `<span class="addr-perm-badge">★ Permanen</span>` : `<span>Sisa ${ttlRemaining(item.expires_at)}</span>`}
            ${item.msg_count > 0 ? `<span class="addr-badge">${item.msg_count} email${item.unread_count > 0 ? ` • ${item.unread_count} baru` : ""}</span>` : ""}
          </div>
        </div>
        <div class="addr-acts">
          <button type="button" class="addr-act-btn ${item.pinned ? "pinned" : ""}" data-act="pin" title="Pin permanen">${item.pinned ? "★" : "☆"}</button>
          <button type="button" class="addr-act-btn" data-act="copy" title="Copy">${ICON_COPY}</button>
          <button type="button" class="addr-act-btn del" data-act="del" title="Hapus alamat & email">✕</button>
        </div>
      </div>
    `).join("");

    box.querySelectorAll(".addr-item").forEach((row) => {
      const email = row.dataset.email;
      const item = savedInboxes.find((x) => x.email === email);
      row.addEventListener("click", async () => {
        await switchEmail(email);
        closeModal();
      });
      row.querySelector('[data-act="pin"]').addEventListener("click", async (e) => {
        e.stopPropagation();
        await api(`/api/inboxes/${encodeURIComponent(email)}`, {
          method: "PATCH",
          body: JSON.stringify({ pinned: !item.pinned }),
        });
        await refreshInboxes();
        renderModalRows();
      });
      row.querySelector('[data-act="copy"]').addEventListener("click", (e) => {
        e.stopPropagation();
        copyText(email, "Email");
      });
      row.querySelector('[data-act="del"]').addEventListener("click", (e) => {
        e.stopPropagation();
        armOrConfirm(e.currentTarget, "Hapus?", async () => {
          await api(`/api/inboxes/${encodeURIComponent(email)}`, { method: "DELETE" });
          if ($("activeEmail").value.trim() === email) {
            localStorage.removeItem("cfmail_active_email");
            syncActiveAddressUI("");
            selectedId = null;
            $("desk").classList.remove("mobile-detail");
            renderEmptyDetail();
          }
          await Promise.all([refreshInboxes(), loadMessages()]);
          $("modalTitle").textContent = `Addresses.app (${savedInboxes.length})`;
          renderModalRows();
          showToast("Alamat & emailnya dihapus permanen");
        });
      });
    });
  };

  $("addrSearchInput").addEventListener("input", renderModalRows);
  $("modalBody").querySelectorAll(".addr-fbtn").forEach((btn) => {
    btn.addEventListener("click", () => {
      addrModalFilter = btn.dataset.af;
      $("modalBody").querySelectorAll(".addr-fbtn").forEach((b) => b.classList.toggle("active", b === btn));
      renderModalRows();
    });
  });

  renderModalRows();
}

async function openDomainsModal() {
  const initial = await api("/api/domains");
  let activeItems = initial.items || [];
  let scannedZones = [];

  openModal("DomainManager.app", `
    <div id="cfScanCard" class="cf-scan-card">
      <div class="cf-scan-head">
        <div class="cf-scan-title">
          <span>Cloudflare Auto-Scan</span>
          <span id="cfScanBadge" class="cf-scan-badge">Scanning...</span>
        </div>
        <button id="cfScanBtn" type="button" class="os-btn cf-scan-btn">↻ Scan</button>
      </div>
      <div id="cfScanBody" class="cf-scan-status">Memindai zona aktif di Cloudflare...</div>
    </div>

    <form id="addDomForm" style="display:flex;flex-direction:column;gap:10px">
      <div class="dom-sec-lbl">Tambah Manual</div>
      <div class="dom-form-row">
        <input id="newDomInput" class="os-input mono" type="text" placeholder="contoh: domainbaru.com" autocapitalize="off" autocorrect="off" spellcheck="false" required />
        <button id="addDomSubmit" type="submit" class="os-btn pri">Tambah</button>
      </div>
      <label style="display:flex;align-items:flex-start;gap:8px;font-size:12px;color:var(--text-sec);cursor:pointer;line-height:1.4">
        <input id="autoCfChk" type="checkbox" checked style="margin-top:2px;flex-shrink:0" />
        <span>Auto-setup Cloudflare Email Routing, MX/SPF & Catch-All ke Worker</span>
      </label>
      <div id="domErr" class="err-msg"></div>
    </form>

    <div class="dom-sec-lbl" id="domActiveLbl">Domain Aktif (${activeItems.length})</div>
    <div id="domActiveList" style="display:flex;flex-direction:column;gap:8px"></div>
  `);

  const renderActiveList = () => {
    const box = $("domActiveList");
    const lbl = $("domActiveLbl");
    if (!box) return;
    if (lbl) lbl.textContent = `Domain Aktif (${activeItems.length})`;
    box.innerHTML = activeItems.map((d) => `
      <div class="dom-row">
        <div>
          <div class="mono" style="font-weight:700;color:var(--text)">${esc(d.domain)}</div>
          <div style="font-size:11px;color:var(--ok-fg)">${d.zone_id ? `Active Routing • CF (${esc(d.zone_id.slice(0, 8))})` : "Active Routing"}</div>
        </div>
        <button type="button" class="os-btn danger" data-del-dom="${esc(d.domain)}" style="padding:5px 10px;font-size:12px">Hapus</button>
      </div>
    `).join("");

    box.querySelectorAll("[data-del-dom]").forEach((btn) => {
      const dom = btn.dataset.delDom;
      btn.addEventListener("click", () => {
        armOrConfirm(btn, "Yakin?", async () => {
          try {
            await api(`/api/domains/${encodeURIComponent(dom)}`, { method: "DELETE" });
            await refreshDomains();
            const fresh = await api("/api/domains");
            activeItems = fresh.items || [];
            scannedZones = scannedZones.map((z) => (z.domain === dom ? { ...z, registered: false } : z));
            renderActiveList();
            if (scannedZones.length) renderScanBody();
            showToast(`Domain ${dom} dihapus`);
          } catch (err) {
            showToast(err.message);
          }
        });
      });
    });
  };

  const renderScanBody = () => {
    const body = $("cfScanBody");
    const badge = $("cfScanBadge");
    if (!body || !badge) return;
    const available = scannedZones.filter((z) => !z.registered);
    if (!scannedZones.length) {
      badge.className = "cf-scan-badge";
      badge.textContent = "0 zona";
      body.className = "cf-scan-status";
      body.textContent = "Tidak ada zona aktif terdeteksi di akun Cloudflare.";
      return;
    }
    if (!available.length) {
      badge.className = "cf-scan-badge ok";
      badge.textContent = "✓ Sinkron";
      body.className = "cf-scan-status";
      body.textContent = `Semua ${scannedZones.length} domain aktif Cloudflare sudah terhubung.`;
      return;
    }
    badge.className = "cf-scan-badge";
    badge.textContent = `${available.length} baru`;
    body.className = "cf-scan-list";
    body.innerHTML = available.map((z) => `
      <div class="cf-scan-row">
        <div>
          <div class="cf-scan-dom">${esc(z.domain)}</div>
          <div class="cf-scan-sub">Active Zone • CF (${esc(z.zone_id.slice(0, 8))})</div>
        </div>
        <button type="button" class="os-btn pri cf-scan-add-btn" data-scan-add="${esc(z.domain)}">+ Tambah</button>
      </div>
    `).join("");

    body.querySelectorAll("[data-scan-add]").forEach((btn) => {
      const dom = btn.dataset.scanAdd;
      btn.addEventListener("click", async () => {
        if ($("domErr")) $("domErr").textContent = "";
        btn.disabled = true;
        btn.textContent = "Setup...";
        try {
          await api("/api/domains", {
            method: "POST",
            body: JSON.stringify({ domain: dom, auto_cloudflare: true }),
          });
          await refreshDomains();
          const fresh = await api("/api/domains");
          activeItems = fresh.items || [];
          scannedZones = scannedZones.map((z) => (z.domain === dom ? { ...z, registered: true } : z));
          renderActiveList();
          renderScanBody();
          showToast(`Domain ${dom} aktif!`);
        } catch (err) {
          if ($("domErr")) $("domErr").textContent = err.message;
          btn.disabled = false;
          btn.textContent = "+ Tambah";
        }
      });
    });
  };

  const runScan = async () => {
    const body = $("cfScanBody");
    const badge = $("cfScanBadge");
    const scanBtn = $("cfScanBtn");
    if (!body || !badge) return;
    if (scanBtn) scanBtn.disabled = true;
    badge.className = "cf-scan-badge";
    badge.textContent = "Scanning...";
    body.className = "cf-scan-status";
    body.textContent = "Memindai zona aktif di Cloudflare...";
    try {
      const res = await api("/api/domains/scan");
      if (!$("cfScanBody")) return;
      scannedZones = res.zones || [];
      renderScanBody();
    } catch (err) {
      if (!$("cfScanBody")) return;
      badge.className = "cf-scan-badge";
      badge.textContent = "Offline";
      body.className = "cf-scan-status";
      body.textContent = err.message || "Gagal memindai Cloudflare";
    } finally {
      if ($("cfScanBtn")) $("cfScanBtn").disabled = false;
    }
  };

  renderActiveList();
  $("cfScanBtn")?.addEventListener("click", runScan);

  $("addDomForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("domErr").textContent = "";
    const btn = $("addDomSubmit");
    btn.disabled = true;
    btn.textContent = "Setting up...";
    try {
      const domain = $("newDomInput").value.trim().toLowerCase();
      const auto_cloudflare = $("autoCfChk").checked;
      await api("/api/domains", {
        method: "POST",
        body: JSON.stringify({ domain, auto_cloudflare }),
      });
      await refreshDomains();
      const fresh = await api("/api/domains");
      activeItems = fresh.items || [];
      scannedZones = scannedZones.map((z) => (z.domain === domain ? { ...z, registered: true } : z));
      $("newDomInput").value = "";
      renderActiveList();
      if (scannedZones.length) renderScanBody();
      showToast(`Domain ${domain} aktif!`);
    } catch (err) {
      $("domErr").textContent = err.message;
    } finally {
      if ($("addDomSubmit")) {
        $("addDomSubmit").disabled = false;
        $("addDomSubmit").textContent = "Tambah";
      }
    }
  });

  runScan();
}

window.deleteDomainUI = function(dom, btnEl) {
  const run = async () => {
    try {
      await api(`/api/domains/${encodeURIComponent(dom)}`, { method: "DELETE" });
      await refreshDomains();
      showToast(`Domain ${dom} dihapus`);
      await openDomainsModal();
    } catch (err) {
      showToast(err.message);
    }
  };
  if (btnEl) armOrConfirm(btnEl, "Yakin?", run);
  else run();
};

function openApiModal() {
  const email = $("activeEmail").value || "user@example.com";
  const otpCmd = `curl -H "Authorization: Bearer <API_TOKEN>" \\\n  "https://${location.host}/api/otp?to=${email}&wait=30"`;
  const listCmd = `curl -H "Authorization: Bearer <API_TOKEN>" \\\n  "https://${location.host}/api/messages?to=${email}"`;

  openModal("API.app — Automation Snippets", `
    <div style="font-size:12.5px;color:var(--text-sec)">Long-poll OTP endpoint (tunggu hingga 30 detik sampai OTP masuk):</div>
    <pre class="body-pre" style="margin-top:0">${esc(otpCmd)}</pre>
    <button id="copyOtpCurlBtn" type="button" class="os-btn full">${ICON_COPY}<span>Copy OTP cURL</span></button>
    <div style="font-size:12.5px;color:var(--text-sec);margin-top:6px">Daftar email masuk:</div>
    <pre class="body-pre" style="margin-top:0">${esc(listCmd)}</pre>
    <button id="copyListCurlBtn" type="button" class="os-btn full">${ICON_COPY}<span>Copy List cURL</span></button>
  `);

  $("copyOtpCurlBtn").addEventListener("click", () => copyText(otpCmd, "cURL OTP", $("copyOtpCurlBtn")));
  $("copyListCurlBtn").addEventListener("click", () => copyText(listCmd, "cURL List", $("copyListCurlBtn")));
}

async function openRetentionModal() {
  await refreshSettings();
  let picked = retentionHours;

  openModal("Retention.app — Masa Aktif Alamat", `
    <div style="font-size:12.5px;color:var(--text-sec)">Atur masa aktif default untuk alamat <b>baru</b> yang di-generate. Alamat lama tetap mengikuti masa aktifnya masing-masing (Pin <b style="color:var(--star-fg)">★</b> permanen):</div>
    <div id="retOptions" class="ret-options">
      ${RETENTION_PRESETS.map((p) => `
        <button type="button" class="ret-opt ${p.hours === picked ? "active" : ""}" data-hours="${p.hours}">
          <div>
            <div class="ret-opt-title">${esc(p.label)}</div>
            <div class="ret-opt-desc">${esc(p.desc)}</div>
          </div>
          <span class="ret-opt-tag">${esc(p.tag)}</span>
        </button>
      `).join("")}
    </div>
    <label style="display:flex;align-items:flex-start;gap:8px;font-size:12px;color:var(--text-sec);cursor:pointer;line-height:1.4">
      <input id="applyExistingChk" type="checkbox" style="margin-top:2px;flex-shrink:0" />
      <span>Terapkan juga ke semua alamat lama (opsional)</span>
    </label>
    <button id="saveRetentionBtn" type="button" class="os-btn pri full">Simpan Pengaturan</button>
  `);

  $("retOptions").querySelectorAll(".ret-opt").forEach((btn) => {
    btn.addEventListener("click", () => {
      picked = Number(btn.dataset.hours);
      $("retOptions").querySelectorAll(".ret-opt").forEach((b) => b.classList.toggle("active", b === btn));
    });
  });

  $("saveRetentionBtn").addEventListener("click", async () => {
    const btn = $("saveRetentionBtn");
    btn.disabled = true;
    btn.textContent = "Menyimpan...";
    try {
      const apply_existing = $("applyExistingChk").checked;
      await api("/api/settings", {
        method: "PATCH",
        body: JSON.stringify({ retention_hours: picked, apply_existing }),
      });
      retentionHours = picked;
      renderRetentionBadge();
      if (selectedId) {
        const m = await api(`/api/messages/${selectedId}`);
        renderDetail(m);
      } else {
        renderEmptyDetail();
      }
      await Promise.all([loadMessages(), refreshInboxes()]);
      closeModal();
      showToast(`Masa aktif alamat diatur ke ${getRetentionMeta(picked).label}`);
    } catch (err) {
      showToast(err.message);
      btn.disabled = false;
      btn.textContent = "Simpan Pengaturan";
    }
  });
}

async function openStatsModal() {
  const st = await api("/api/stats");
  const kb = (st.db_size_bytes / 1024).toFixed(1);
  openModal("SystemMonitor.app", `
    <div class="stat-grid">
      <div class="stat-box"><div class="stat-lbl">Active Messages</div><div class="stat-val">${st.active_messages}</div></div>
      <div class="stat-box"><div class="stat-lbl">OTP Detected</div><div class="stat-val">${st.messages_with_otp}</div></div>
      <div class="stat-box"><div class="stat-lbl">Uptime</div><div class="stat-val">${fmtUptime(st.uptime_seconds)}</div></div>
      <div class="stat-box"><div class="stat-lbl">SQLite WAL Size</div><div class="stat-val">${kb} KB</div></div>
      <div class="stat-box"><div class="stat-lbl">Active Domains</div><div class="stat-val">${st.domains.length}</div></div>
      <div class="stat-box"><div class="stat-lbl">SSE Clients</div><div class="stat-val">${st.sse_clients}</div></div>
    </div>
  `);
}

function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
  localStorage.setItem("cfmail_theme", t);
  const meta = $("metaThemeColor");
  if (meta) meta.setAttribute("content", t === "light" ? "#f4f6fa" : "#000000");
  const sun = $("themeIconSun");
  const moon = $("themeIconMoon");
  if (sun && moon) {
    sun.classList.toggle("hidden", t !== "dark");
    moon.classList.toggle("hidden", t === "dark");
  }
}

$("themeToggleBtn").addEventListener("click", () => {
  const cur = document.documentElement.getAttribute("data-theme") || "dark";
  const next = cur === "dark" ? "light" : "dark";
  applyTheme(next);
  showToast(next === "light" ? "Daylight Cobalt" : "OLED Cyber Cobalt");
});

applyTheme(localStorage.getItem("cfmail_theme") || "dark");

/* ---------- EVENT BINDINGS ---------- */

$("domainPickerBtn")?.addEventListener("click", openDomainPickerModal);
$("mobileBackBtn")?.addEventListener("click", () => $("desk").classList.remove("mobile-detail"));
$("openDomainsBtn")?.addEventListener("click", openDomainsModal);
$("openAddressesBtn")?.addEventListener("click", openAddressesModal);
$("activeEmail")?.addEventListener("click", openAddressesModal);
bindHorizontalWheel($("pinnedChips"));
bindHorizontalWheel($("recentChips"));
$("openRetentionBtn").addEventListener("click", openRetentionModal);
$("openApiBtn").addEventListener("click", openApiModal);
$("openStatsBtn").addEventListener("click", openStatsModal);
$("modalCloseBtn").addEventListener("click", closeModal);
$("modalCloseDot").addEventListener("click", closeModal);
$("modalOverlay").addEventListener("click", (e) => { if (e.target === $("modalOverlay")) closeModal(); });

$("toggleTokenBtn").addEventListener("click", () => {
  const inp = $("tokenInput");
  inp.type = inp.type === "password" ? "text" : "password";
});

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("loginErr").textContent = "";
  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: $("tokenInput").value }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Token tidak valid");
    }
    await initApp();
  } catch (err) {
    $("loginErr").textContent = err.message;
  }
});

$("genBtn").addEventListener("click", generateEmail);
$("copyEmailBtn").addEventListener("click", () => copyText($("activeEmail").value, "Email", $("copyEmailBtn")));
$("refreshBtn").addEventListener("click", () => { loadMessages(); showToast("Diperbarui"); });
$("inboxMenuBtn").addEventListener("click", () => {
  if ($("inboxDrawer").classList.contains("hidden")) openInboxDrawer();
  else closeInboxDrawer();
});
$("inboxDrawerCloseBtn").addEventListener("click", closeInboxDrawer);
$("inboxDrawerBackdrop").addEventListener("click", closeInboxDrawer);
$("markAllReadBtn")?.addEventListener("click", markAllRead);
$("gdMarkAllReadBtn")?.addEventListener("click", markAllRead);

$("inboxScopeTag").addEventListener("click", () => {
  if (inboxChipFilter !== "all") {
    inboxChipFilter = "all";
    syncInboxControlsUI();
    applyInboxChipFilter();
    return;
  }
  if (inboxScope !== "current") {
    inboxScope = "current";
    syncInboxControlsUI();
    syncUnreadIndicators();
    loadMessages();
  }
});

$("otherUnreadOpenBtn").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  if (btn.dataset.mode === "single" && btn.dataset.email) {
    await switchEmail(btn.dataset.email);
    const newestUnread = scopeMessages.find((m) => !m.is_read) || scopeMessages[0];
    if (newestUnread) await selectMsg(newestUnread.id);
  } else {
    inboxScope = "all";
    inboxChipFilter = "unread";
    closeInboxDrawer();
    syncInboxControlsUI();
    syncUnreadIndicators();
    await loadMessages();
  }
});

document.querySelectorAll("#inboxDrawer [data-gd-scope]").forEach((btn) => {
  btn.addEventListener("click", () => {
    inboxScope = btn.dataset.gdScope || "current";
    inboxChipFilter = "all";
    closeInboxDrawer();
    syncInboxControlsUI();
    syncUnreadIndicators();
    loadMessages();
  });
});

document.querySelectorAll("#inboxDrawer [data-gd-filter]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const f = btn.dataset.gdFilter || "all";
    inboxChipFilter = inboxChipFilter === f ? "all" : f;
    // If user clicks Belum Dibaca while current address has 0 unread but others have unread, jump to All Inboxes
    if (inboxChipFilter === "unread" && inboxScope === "current") {
      const curUnread = scopeMessages.filter((m) => !m.is_read).length;
      const totalUnread = savedInboxes.reduce((sum, x) => sum + (x.unread_count || 0), 0);
      if (curUnread === 0 && totalUnread > 0) {
        inboxScope = "all";
      }
    }
    closeInboxDrawer();
    syncInboxControlsUI();
    syncUnreadIndicators();
    await loadMessages();
  });
});
$("searchInput").addEventListener("input", () => {
  clearTimeout($("searchInput")._t);
  $("searchInput")._t = setTimeout(loadMessages, 200);
});
$("logoutBtn").addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST" });
  showLogin();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") { closeInboxDrawer(); return closeModal(); }
  if (["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) return;
  if (e.key === "/") { e.preventDefault(); $("searchInput").focus(); }
  else if (e.key === "g") { generateEmail(); }
  else if (e.key === "r") { loadMessages(); showToast("Diperbarui"); }
});

(async () => {
  try {
    await api("/api/auth/check");
    await initApp();
  } catch {
    showLogin();
  }
})();
