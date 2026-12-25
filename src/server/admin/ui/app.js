"use strict";
// State, routing, API calls and views. Everything on screen is built from components.js.
// Asset and API URLs resolve against app.js's own directory so deep routes work both at
// the domain root and under a reverse-proxy prefix.

const ROOT = new URL(".", document.currentScript?.src ?? location.href);
const rootUrl = (path = "") => new URL(path, ROOT);
const rootHref = (path = "") => {
  const url = rootUrl(path);
  return url.pathname + url.search + url.hash;
};

async function api(method, path, body) {
  const options = { method, credentials: "same-origin" };
  if (method !== "GET") {
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(body ?? {});
  }
  const response = await fetch(rootHref("api/" + path), options);
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON, handled below */ }
  if (response.status === 401 && path !== "login") {
    boot();
    throw new Error("请先登录");
  }
  if (!response.ok) throw new Error(data?.error ?? "请求失败（" + response.status + "）");
  return data;
}

const time = (seconds) => seconds ? new Date(seconds * 1000).toLocaleString("zh-CN", { hour12: false }) : "—";
const short = (text) => text ? text.slice(0, 8) : "—";

// Make a change, say so, redraw. Buttons and forms show a failure in a toast.
function changes(action, done) {
  return async () => {
    await action();
    if (done) toast(done, "success");
    await refresh();
  };
}

function ask(message, action, done, { danger = true, confirmLabel } = {}) {
  return () => dialog({
    message, danger, confirmLabel, action,
    after: () => { toast(done, "success"); return refresh(); },
  });
}

function askText({ label, value, type, placeholder, ready, ...rest }, action, done, after = refresh) {
  return () => dialog({
    ...rest, ready, action,
    control: field(label, input({ type, value, placeholder, autocomplete: type === "password" ? "new-password" : "off" })),
    after: () => { toast(done, "success"); return after(); },
  });
}

const askNewPassword = (path) => askText({
  title: "重置密码",
  message: "新的初始密码，对方下次登录时必须修改。对方当前的登录会被退出。",
  label: "新的初始密码",
  type: "password",
}, (password) => api("POST", path, { password }), "已重置");

const STATUS = { active: "可用", used: "已用完", expired: "已过期" };
const STATUS_TONE = { active: "success", used: "muted", expired: "muted" };
const STANDING = { super: "超管", owner: "owner", admin: "管理员" };
const ROLE = { owner: "owner", admin: "管理员" };
const ROLE_TONE = { owner: "success", admin: "neutral" };
const ACTIONS = {
  login: "登录", login_failed: "登录失败", logout: "退出", change_password: "修改密码", end_session: "结束会话",
  update_settings: "修改服务设置", create_workspace: "创建工作区", update_workspace: "修改工作区", delete_workspace: "删除工作区",
  delete_user: "删除账号", reset_password: "重置密码", add_admin: "添加管理员", remove_admin: "移除管理员", set_role: "修改角色",
  create_code: "生成 Code", update_code: "修改 Code", delete_code: "删除 Code",
  create_managed_key: "生成托管密钥", rotate_managed_key: "更换托管密钥", download_controller: "下载控制端",
  copy_code: "复制 Code", copy_token: "复制 Token", add_ssh_key: "添加 SSH 公钥", delete_ssh_key: "删除 SSH 公钥",
  kick: "踢出", unkick: "解除踢出", add_ban: "拉黑", remove_ban: "解除拉黑", create_token: "创建 Token", delete_token: "删除 Token",
};

let me = null;
let pages = {};
let current = { scope: null, tab: null };
let poll = null;
let drawSeq = 0;

const wsPath = (path = "") => "w/" + current.scope + path;
const myWorkspace = () => me?.workspaces.find((w) => w.id === current.scope);
const addButton = (label, id, onclick) => button(label, { id, size: "sm", variant: "primary", onclick });
const list = (key, load, render) => pagedList(
  pages[key] ??= { q: "", offset: 0 },
  load,
  render,
  () => { if (current.tab === key) syncUrl({ replace: true }); },
);

function show(...nodes) {
  closeOverlays();
  document.getElementById("root").replaceChildren(...nodes);
}

// ---- Before the console opens ----

function showLogin() {
  stopPolling();
  document.title = "varco 管理后台";
  me = null; pages = {}; current = { scope: null, tab: null };
  const user = input({ autocomplete: "username", required: true });
  const pass = input({ type: "password", autocomplete: "current-password" });
  const form = formOf({ id: "login-form" }, async () => {
    await api("POST", "login", { username: user.value, password: pass.value });
    await boot();
  },
    field("用户名", user),
    field("密码", pass),
    formActions(submitButton("登录")));
  const page = authPage("varco 管理后台", null, form);
  page.append(el("a", { class: "auth-link", href: rootHref("downloads") }, "下载客户端"));
  show(page);
}

async function viewDownloadList() {
  const { site, version, clients } = await api("GET", "downloads");
  const platforms = [...new Set(clients.map((c) => c.platform))];
  return el("div", { class: "downloads" },
    el("p", {}, "官网：", el("a", { href: site, target: "_blank", rel: "noopener noreferrer" }, site.replace(/^https:\/\/|\/$/g, "")),
      el("span", { class: "muted" }, "（最新版本和使用说明）")),
    clients.length
      ? [
        el("p", { class: "muted" }, "也可以直接从这台服务端下载（版本 " + version + "）："),
        platforms.map((platform) => el("div", { class: "download-row" },
          el("strong", {}, platform),
          el("span", { class: "download-links" }, clients.filter((c) => c.platform === platform).map((c) =>
            el("a", { href: rootHref("downloads/" + c.file), download: c.file, title: c.file }, c.arch + " · " + bytes(c.size)))))),
      ]
      : el("p", { class: "muted" }, "这台服务端没有附带客户端，请到官网下载。"));
}

const viewDownloads = async () => card("下载客户端", {}, await viewDownloadList());

function showChangePassword() {
  stopPolling();
  document.title = "请先修改密码 · varco 管理后台";
  const pass = input({ type: "password", id: "new-password", autocomplete: "new-password" });
  show(authPage("请先修改密码", "这是首次登录或密码刚被重置。密码没有任何限制，由你自己决定。",
    formOf({ id: "password-form" }, async () => {
      await api("POST", "me/password", { password: pass.value });
      await boot();
    },
      field("新密码", pass),
      formActions(submitButton("保存"))),
    button("退出", { variant: "ghost", onclick: logout })));
}

async function showSetup() {
  stopPolling();
  document.title = "初始化服务 · varco 管理后台";
  const settings = await api("GET", "settings");
  const addr = input({ id: "setup-addr", mono: true, value: settings.public_addr ?? settings.suggested_public_addr, required: true });
  const listen = input({ id: "setup-listen", mono: true, value: settings.relay_listen ?? settings.suggested_relay_listen, required: true });
  show(authPage("初始化服务", "客户端按对外地址连接中继。保存后中继开始监听。",
    formOf({ id: "setup-form" }, async () => {
      await api("PUT", "settings", { public_addr: addr.value, relay_listen: listen.value });
      await boot();
    },
      field("对外地址（写进 Code）", addr, { hint: "TCP 填写 host:port，WSS 填写 wss://host[:port]/varco/ws" }),
      field("中继监听地址", listen),
      formActions(submitButton("保存")))));
}

async function logout() {
  try { await api("POST", "logout"); } catch (error) { toast(error.message, "error"); }
  history.replaceState(null, "", rootHref(""));
  showLogin();
}

async function boot() {
  try {
    me = await fetchMe();
  } catch {
    return showLogin();
  }
  if (!me) return showLogin();
  if (me.must_change_password) return showChangePassword();
  if (me.setup_needed) {
    try { return await showSetup(); } catch (error) { return toast(error.message, "error"); }
  }
  applyLocation({ replace: true });
  drawApp();
  startPolling();
}

async function fetchMe() {
  const response = await fetch(rootHref("api/me"), { credentials: "same-origin" });
  if (response.status === 401) return null;
  if (!response.ok) throw new Error("请求失败（" + response.status + "）");
  return response.json();
}

// ---- Routing and the console ----

const WORKSPACE_TABS = [
  ["members", "在线成员"], ["codes", "Code"], ["bans", "黑名单"], ["connections", "连接历史"],
  ["audit", "审计"], ["tokens", "Token"], ["admins", "管理员"],
];
const SYSTEM_TABS = [
  ["workspaces", "工作区"], ["users", "账号"], ["sbans", "全局黑名单"], ["saudit", "全局审计"],
  ["stokens", "超管 Token"], ["settings", "服务设置"],
];
const SYSTEM_SLUG_TO_TAB = {
  workspaces: "workspaces", users: "users",
  bans: "sbans", sbans: "sbans",
  audit: "saudit", saudit: "saudit",
  tokens: "stokens", stokens: "stokens",
  settings: "settings", downloads: "downloads", me: "me",
};
const SYSTEM_TAB_TO_SLUG = {
  workspaces: "workspaces", users: "users",
  sbans: "bans", saudit: "audit", stokens: "tokens",
  settings: "settings", downloads: "downloads", me: "me",
};
const WORKSPACE_TAB_KEYS = new Set([...WORKSPACE_TABS.map(([key]) => key), "downloads", "me"]);
const PAGED_TABS = new Set(["codes", "bans", "connections", "audit", "sbans", "saudit"]);

function tabsFor(scope = current.scope) {
  if (scope === "system") return SYSTEM_TABS;
  const ws = me?.workspaces.find((w) => w.id === scope);
  if (!ws) return [];
  return WORKSPACE_TABS.filter(([key]) => key !== "admins" || ws.standing !== "admin");
}

const defaultScope = () => me.workspaces[0]?.id ?? (me.is_super ? "system" : null);
const validScope = (scope) => scope === "system" ? Boolean(me?.is_super) : typeof scope === "number" && Boolean(me?.workspaces.some((w) => w.id === scope));
const defaultTab = (scope) => tabsFor(scope)[0]?.[0] ?? null;
const validTab = (scope, tab) => Boolean(tab) && (tab === "me" || tab === "downloads" || tabsFor(scope).some(([key]) => key === tab));

function routeHref(scope = current.scope, tab = current.tab, pageState = null) {
  let sub = "";
  const params = new URLSearchParams();
  if (scope === "system") {
    sub = "system/" + (SYSTEM_TAB_TO_SLUG[tab] ?? "workspaces");
  } else if (typeof scope === "number") {
    sub = "w/" + scope + "/" + (tab ?? "members");
  } else if (tab === "me") {
    sub = "me";
  } else if (tab === "downloads") {
    params.set("tab", "downloads");
  }
  if (PAGED_TABS.has(tab) && pageState) {
    if (pageState.q) params.set("q", pageState.q);
    if (pageState.offset > 0) params.set("offset", String(pageState.offset));
  }
  const base = rootHref(sub);
  const qs = params.toString();
  return qs ? base + "?" + qs : base;
}

function parseLocation(loc = location) {
  let rel = loc.pathname.startsWith(ROOT.pathname)
    ? loc.pathname.slice(ROOT.pathname.length)
    : loc.pathname.replace(/^\//, "");
  rel = rel.replace(/^\/+|\/+$/g, "");
  let search = loc.search;
  if (!rel && loc.hash.startsWith("#/")) {
    const hashUrl = new URL(loc.hash.slice(2), ROOT);
    rel = hashUrl.pathname.slice(ROOT.pathname.length).replace(/^\/+|\/+$/g, "");
    if (!search) search = hashUrl.search;
  }
  const params = new URLSearchParams(search);
  const q = params.get("q") ?? "";
  const rawOffset = Number.parseInt(params.get("offset") ?? "0", 10);
  const offset = Number.isFinite(rawOffset) && rawOffset > 0 ? rawOffset : 0;

  if (!rel) {
    return { scope: null, tab: params.get("tab") === "downloads" ? "downloads" : null, q, offset, explicitScope: false };
  }
  if (rel === "me") {
    return { scope: null, tab: "me", q, offset, explicitScope: false };
  }
  const parts = rel.split("/");
  if (parts[0] === "system" && parts.length <= 2) {
    return { scope: "system", tab: parts[1] ? (SYSTEM_SLUG_TO_TAB[parts[1]] ?? null) : null, q, offset, explicitScope: true };
  }
  if (parts[0] === "w" && /^[1-9]\d*$/.test(parts[1] ?? "") && parts.length <= 3) {
    const ws = Number(parts[1]);
    const tab = parts[2] && WORKSPACE_TAB_KEYS.has(parts[2]) ? parts[2] : null;
    return { scope: ws, tab, q, offset, explicitScope: true };
  }
  return { scope: null, tab: null, q: "", offset: 0, explicitScope: false };
}

function resolveRoute(parsed) {
  const scope = validScope(parsed.scope) ? parsed.scope : defaultScope();
  const scopeFellBack = parsed.explicitScope && scope !== parsed.scope;
  const candidateTab = scopeFellBack ? null : parsed.tab;
  const tab = validTab(scope, candidateTab) ? candidateTab : defaultTab(scope);
  const keepQuery = !scopeFellBack && (parsed.tab === null || tab === parsed.tab) && PAGED_TABS.has(tab);
  return { scope, tab, q: keepQuery ? parsed.q : "", offset: keepQuery ? parsed.offset : 0 };
}

function syncUrl({ replace = false } = {}) {
  const target = routeHref(current.scope, current.tab, pages[current.tab]);
  const now = location.pathname + location.search;
  if (now === target && !location.hash) return;
  if (replace) history.replaceState(null, "", target);
  else history.pushState(null, "", target);
}

function applyLocation({ replace = true } = {}) {
  const resolved = resolveRoute(parseLocation());
  if (resolved.scope !== current.scope) pages = {};
  current = { scope: resolved.scope, tab: resolved.tab };
  if (PAGED_TABS.has(resolved.tab)) {
    pages[resolved.tab] = { q: resolved.q, offset: resolved.offset };
  }
  syncUrl({ replace });
}

function navigate(scope, tab, { replace = false } = {}) {
  const nextScope = validScope(scope) ? scope : defaultScope();
  const nextTab = validTab(nextScope, tab) ? tab : defaultTab(nextScope);
  const sameRoute = nextScope === current.scope && nextTab === current.tab;
  if (nextScope !== current.scope) pages = {};
  else if (!sameRoute && nextTab) delete pages[nextTab];
  current = { scope: nextScope, tab: nextTab };
  syncUrl({ replace: replace || sameRoute });
  drawApp();
}

function switchScope(scope) {
  navigate(scope, null);
}

function userMenu() {
  const scopes = [
    ...(me.is_super ? [{ label: "系统管理", icon: "shield", checked: current.scope === "system", onselect: () => switchScope("system") }] : []),
    ...me.workspaces.map((w) => ({
      label: w.name, hint: STANDING[w.standing], icon: "layers", checked: w.id === current.scope, onselect: () => switchScope(w.id),
    })),
  ];
  const trigger = el("button", { type: "button", id: "user-menu", class: "user-trigger" },
    el("span", { class: "user-avatar" }, me.username.slice(0, 1).toUpperCase()),
    el("span", { class: "user-name" }, me.username),
    icon("chevron"));
  return dropdownMenu(trigger, [
    scopes.length ? { title: "切换工作区", scroll: true, items: scopes } : null,
    { items: [
      { label: "我的账号设置", icon: "settings", checked: current.tab === "me", onselect: () => navigate(current.scope, "me") },
      { label: "退出", id: "logout", icon: "logout", onselect: logout },
    ] },
  ]);
}

function drawApp() {
  const items = tabsFor();
  if (current.tab !== "me" && current.tab !== "downloads" && !items.some(([key]) => key === current.tab)) {
    current.tab = items[0]?.[0] ?? null;
    syncUrl({ replace: true });
  }
  const scopeName = current.scope === "system" ? "系统管理" : myWorkspace()?.name;
  const tabItems = [
    ...items.map(([key, label]) => [key, label, { href: routeHref(current.scope, key) }]),
    ["downloads", "下载客户端", { end: true, href: routeHref(current.scope, "downloads") }],
    ["me", "我的账号设置", { end: true, href: routeHref(current.scope, "me") }],
  ];
  const tabLabel = tabItems.find(([key]) => key === current.tab)?.[1];
  document.title = [tabLabel, scopeName, "varco 管理后台"].filter(Boolean).join(" · ");
  const homeScope = defaultScope();
  const homeTab = defaultTab(homeScope);
  const content = el("main", { id: "content" });
  show(
    el("header", { class: "topbar" },
      el("a", {
        class: "topbar-home",
        href: routeHref(homeScope, homeTab),
        onclick: (event) => {
          if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
          event.preventDefault();
          navigate(homeScope, homeTab);
        },
      }, logo()),
      scopeName && el("span", { class: "topbar-scope", title: scopeName }, scopeName),
      el("span", { class: "topbar-spacer" }),
      userMenu()),
    tabs(tabItems, current.tab, (key) => navigate(current.scope, key)),
    content,
  );
  // On a narrow screen the tab bar scrolls, and the chosen tab may be off the end.
  document.querySelector(".tab.is-active")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  drawTab(content);
}

async function drawTab(content) {
  const seq = ++drawSeq;
  const draw = VIEWS[current.tab] ?? viewNothing;
  try {
    const view = await draw();
    if (seq !== drawSeq) return;
    content.replaceChildren(...[view].flat().filter(Boolean));
  } catch (error) {
    if (seq === drawSeq) toast(error.message, "error");
  }
}

// Forms keep what is being typed: only lists that nobody edits redraw on the timer.
async function refresh() {
  const content = document.getElementById("content");
  if (content) await drawTab(content);
}

function startPolling() {
  stopPolling();
  poll = setInterval(() => {
    if (current.tab === "members" && document.visibilityState === "visible") refresh().catch(() => {});
  }, 5000);
}

function stopPolling() {
  clearInterval(poll);
}

function viewNothing() {
  return card(null, {}, el("p", { class: "muted" }, "你的账号还没有加入任何工作区，请联系超管。"));
}

// ---- Workspace views ----

async function viewMembers() {
  const [overview, page, kicked] = await Promise.all([
    api("GET", wsPath()), api("GET", wsPath("/members?limit=500")), api("GET", wsPath("/kicked")),
  ]);
  const summary = overview.stats ?? {};
  const banIp = (m) => ask("拉黑 IP " + m.peer + "？同一出口后的所有人都会被断开，只在这个工作区生效。",
    () => api("POST", wsPath("/bans"), { kind: "ip", value: m.peer, note: m.hostname }), "已拉黑 IP", { confirmLabel: "拉黑" });
  const banDevice = (m) => ask("拉黑设备 " + m.hostname + "？这台设备重开程序或换 Code 都进不来。克隆的系统可能共用同一个 ID。",
    () => api("POST", wsPath("/bans"), { kind: "device", value: m.device, note: m.hostname }), "已拉黑设备", { confirmLabel: "拉黑" });
  return [
    stats(
      stat(overview.workspace.name + " · " + overview.workspace.cidr, (summary.online ?? 0) + " / " + (summary.capacity ?? 0), "在线"),
      stat("累计收发（重启后清零）", bytes(summary.rx_bytes) + " / " + bytes(summary.tx_bytes))),
    card("在线成员", { hint: "踢出：断开并结束这次运行，对方重开程序后，只要 Code 还有效就能回来。要彻底拦住，请删除 Code 并拉黑设备。" },
      dataTable(["主机名", "虚拟 IP", "来源 IP", "设备", "Code", "上线时间", "收 / 发", "操作"],
        page.items.map((m) => [
          m.hostname,
          monoCell(m.ip),
          monoCell(m.peer ?? "—"),
          monoCell(m.device ? short(m.device) : "未知设备", m.device ?? "这台设备没有上报 ID，不能按设备拉黑"),
          monoCell(short(m.code)),
          time(m.since),
          bytes(m.rx_bytes) + " / " + bytes(m.tx_bytes),
          rowActions(
            rowButton("踢出", ask("踢出 " + m.hostname + "？", () => api("POST", wsPath("/members/kick"), { id: m.id }), "已踢出", { confirmLabel: "踢出" }), { danger: true }),
            m.device && rowButton("拉黑设备", banDevice(m), { danger: true }),
            m.peer && rowButton("拉黑 IP", banIp(m), { danger: true })),
        ]),
        "现在没有人在线")),
    kicked.length ? card("已踢出", { hint: "记录保留 7 天。解除后，那次运行如果还开着，会自动连回来。" },
      dataTable(["主机名", "时间", "操作"], kicked.map((k) => [
        k.hostname,
        time(k.at),
        rowActions(rowButton("解除", changes(() => api("DELETE", wsPath("/kicked/" + encodeURIComponent(k.client))), "已解除"))),
      ]), "")) : null,
  ];
}

function limitText(code) {
  const parts = [];
  if (code.max_uses) parts.push("最多 " + code.max_uses + " 次");
  if (code.expires_at) parts.push("至 " + time(code.expires_at));
  return parts.join("，") || "永久";
}

function packageActionsFor({ code, ticket }, clients, hasSshKey) {
  const linkHolder = el("span", { hidden: true });
  let timer;
  const copyLabel = hasSshKey ? "复制协助链接" : "复制入网链接";
  const copyLink = button(copyLabel, {
    size: "sm",
    onclick: async () => {
      let resolved = ticket;
      if (!resolved) {
        try {
          setBusy(copyLink, true);
          resolved = (await api("POST", "downloads/prepare", { code })).ticket;
        } catch (error) {
          toast(error.message, "error");
          return;
        } finally {
          setBusy(copyLink, false);
        }
      }
      const linkUrl = rootUrl("downloads?id=" + encodeURIComponent(resolved)).href;
      linkHolder.textContent = linkUrl;
      const ok = await copyText(linkUrl, linkHolder);
      copyLink.lastChild.textContent = ok ? "链接已复制" : "复制失败";
      clearTimeout(timer);
      timer = setTimeout(() => { copyLink.lastChild.textContent = copyLabel; }, 2000);
    },
  });
  if (!clients.length) return [linkHolder, copyLink];

  const trigger = packageButton(clients, hasSshKey ? "下载协助包" : "下载入网包",
    hasSshKey ? "选择客户系统（含 SSH 公钥）" : "选择客户系统（仅入网）", async (file) => {
      const payload = ticket ? { ticket } : { code };
      const prepared = await api("POST", "downloads/prepare", payload);
      return rootHref("downloads/assist/" + encodeURIComponent(prepared.ticket) + "/" + encodeURIComponent(file));
    });
  return [linkHolder, copyLink, trigger];
}

function packageButton(clients, label, title, hrefForFile) {
  const trigger = button(label, { size: "sm", icon: "chevron" });
  dropdownMenu(trigger, [{
    title,
    items: clients.map((c) => ({
      label: c.platform + " · " + c.arch,
      hint: bytes(c.size),
      onselect: async () => {
        try {
          setBusy(trigger, true);
          const link = el("a", { href: await hrefForFile(c.file) });
          document.body.append(link);
          link.click();
          link.remove();
        } catch (error) {
          toast(error.message, "error");
        } finally {
          setBusy(trigger, false);
        }
      },
    })),
  }]);
  return trigger;
}

function managedKeyRow(id, shown, clients, useIp) {
  const path = wsPath("/codes/" + id);
  const change = (action) => api("PATCH", path, { managed_key: action });
  const label = (title, hint, ...actions) => el("div", { class: "secret-head" },
    el("div", { class: "secret-label" }, el("strong", {}, title), el("span", { class: "secret-hint" }, hint)),
    el("div", { class: "secret-actions" }, actions));
  if (!shown.managed) {
    return label("托管 SSH 密钥", "服务器为此 Code 生成一对密钥，控制端与协助端自动同步。",
      button("生成密钥", { size: "sm", disabled: !shown.ticket, onclick: async () => {
        await change("create");
        await showCodeCopies(id, useIp);
      } }));
  }
  const rotate = button("更换密钥", { size: "sm", onclick: () => dialog({
    title: "更换托管密钥",
    message: "在线设备将自动更新，当前 SSH 连接可能中断。已分发的控制端仍可使用。",
    confirmLabel: "更换密钥",
    action: () => change("rotate"),
    after: () => {
      toast("已更换密钥", "success");
      showCodeCopies(id, useIp).catch((error) => toast(error.message, "error"));
    },
  }) });
  return el("div", { class: "secret-row" },
    label("托管 SSH 密钥", shown.managed.fingerprint, rotate),
    shown.ticket ? [
      label("控制端", "可获取此密钥的私钥，仅发给受信任的运营人员。",
        clients.length ? packageButton(clients, "下载控制端", "选择运营人员的系统",
          (file) => rootHref("api/" + path + "/copies?controller=" + encodeURIComponent(file) + "&ip=" + useIp)) : null),
      label("被控端", "将协助链接或协助包发给客户。",
        packageActionsFor({ ticket: shown.managed.assist_ticket }, clients, true)),
    ] : el("p", { class: "muted" }, "此 Code 已过期或次数已用完，无法分发。"));
}

async function showCodeCopies(id, preferIp = false) {
  const [copies, catalog] = await Promise.all([
    api("GET", wsPath("/codes/" + id + "/copies")),
    api("GET", "downloads").catch(() => ({ clients: [] })),
  ]);
  const clients = catalog.clients ?? [];
  const rows = el("div", { class: "code-copies" });
  const modes = el("div", { class: "address-modes" });
  const draw = (useIp) => {
    const shown = useIp ? copies.ip : copies;
    rows.replaceChildren(
      ...[
        secretRow({
          label: "默认 Code",
          hint: "只入网，不开启 SSH",
          secret: shown.code,
          actions: packageActionsFor(shown, clients, false),
        }),
        managedKeyRow(id, shown, clients, useIp),
        copies.keyed.length
          ? el("p", { class: "muted" }, "需要远程协助时，选择下方对应的 SSH 公钥，将协助链接或协助包发给客户。")
          : el("p", { class: "muted" }, "在“我的账号设置”里添加 SSH 公钥后，这里会多出对应的快速援助包与联合 Code。"),
        ...shown.keyed.map((key) => secretRow({
          label: "快速援助：" + key.name,
          hint: key.fingerprint,
          secret: key.code,
          actions: packageActionsFor(key, clients, true),
        })),
      ]);
    if (!copies.ip) return;
    modes.replaceChildren(
      button("域名 " + copies.server, { id: "address-domain", size: "sm", variant: useIp ? undefined : "primary", onclick: () => draw(false) }),
      button("IP " + copies.ip.address, { id: "address-ip", size: "sm", variant: useIp ? "primary" : undefined, onclick: () => draw(true) }));
  };
  draw(preferIp && !!copies.ip);
  sheet({ title: "复制 Code 与分发入网包、协助包" },
    copies.ip && [modes, el("p", { class: "muted" }, "对方 DNS 有故障时发 IP 版。服务器换 IP 后，IP 版 Code 会连不上。")],
    copies.ip_error && notice(copies.ip_error, "warn"),
    rows);
}

const CODE_KINDS = {
  once: { label: "一次性", max: 1 },
  timed: { label: "限时（到期前不限次数）", duration: true },
  both: { label: "限时限次", max: true, duration: true },
  permanent: { label: "永久（适合无人值守的机器）" },
};

function kindOf(code) {
  if (code.expires_at) return code.max_uses ? "both" : "timed";
  return code.max_uses ? "once" : "permanent";
}

// Creating and changing a Code are one dialog. A Code's type and use limit are fixed
// once it exists, so they stay visible but locked; without `code` it is a new one.
function codeDialog(code) {
  const kind = select({
    id: "code-kind",
    disabled: !!code,
    value: code ? kindOf(code) : undefined,
    onchange: () => sync(),
    options: Object.entries(CODE_KINDS).map(([value, choice]) => ({ value, label: choice.label })),
  });
  const duration = input({ id: "code-duration", value: code ? "" : "24h", placeholder: code ? "留空不变，或 30m、24h、7d" : "30m、24h、7d" });
  const maxUses = input({ id: "code-max", type: "number", min: "1", value: String(code?.max_uses ?? 3), disabled: !!code });
  const note = input({ id: "code-note", value: code?.note ?? "", placeholder: "发给谁、做什么用" });
  const durationField = field("有效时长", duration, code && { hint: "当前至 " + time(code.expires_at) + "，填写后从现在起算，不影响已连接的设备" });
  const maxField = field("最多使用次数", maxUses, { hint: "每次运行算一次" });
  function sync() {
    const choice = CODE_KINDS[kind.value];
    durationField.hidden = !choice.duration;
    maxField.hidden = choice.max !== true;
  }
  sync();
  let created = null;
  formDialog({
    title: code ? "修改 Code" : "生成 Code",
    confirmLabel: code ? "保存" : "生成",
    fields: [field("类型", kind, code && { hint: "类型和次数在生成后不能修改" }), durationField, maxField, field("备注", note)],
    action: async () => {
      const choice = CODE_KINDS[kind.value];
      if (code) {
        const body = { note: note.value };
        if (!durationField.hidden && duration.value.trim()) body.duration = duration.value;
        await api("PATCH", wsPath("/codes/" + code.id), body);
        return;
      }
      const body = { note: note.value };
      if (choice.duration) body.duration = duration.value;
      if (choice.max === true) body.max_uses = Number(maxUses.value);
      else if (choice.max) body.max_uses = choice.max;
      created = await api("POST", wsPath("/codes"), body);
    },
    after: async () => {
      if (code) toast("已保存", "success");
      await refresh();
      if (created) await showCodeCopies(created.id).catch((error) => toast(error.message, "error"));
    },
  });
}

function codeRows(items) {
  return dataTable(["ID", "限制", "状态", "备注", "使用者", "创建时间", "操作"],
    items.map((c) => [
      monoCell(short(c.id), c.id),
      limitText(c),
      badge(STATUS[c.status] ?? c.status, STATUS_TONE[c.status]),
      cell(c.note || "—", { wrap: true }),
      cell(c.used_by.length ? c.used_by.map((u) => u.hostname + "（" + u.peer + "）").join("，") : "—", { wrap: true }),
      time(c.created_at),
      rowActions(
        rowButton("复制", () => showCodeCopies(c.id)),
        rowButton("修改", () => codeDialog(c)),
        rowButton("删除", ask("删除这个 Code？用它进来的设备会被立即断开，不能再连接，记录也一并删除，不能恢复。", () => api("DELETE", wsPath("/codes/" + c.id)), "已删除", { confirmLabel: "删除" }), { danger: true })),
    ]),
    "还没有生成过 Code");
}

function viewCodes() {
  return card("Code", { action: addButton("生成 Code", "code-new", () => codeDialog()) },
    list("codes", (query) => api("GET", wsPath("/codes?" + query)), codeRows));
}

function banRows(items, remove) {
  return dataTable(["类型", "内容", "备注", "到期", "时间", "操作"],
    items.map((b) => [
      b.kind === "ip" ? "IP" : "设备",
      monoCell(b.kind === "ip" ? b.value : short(b.value), b.value),
      cell(b.note || "—", { wrap: true }),
      b.expires_at ? time(b.expires_at) : "永久",
      time(b.created_at),
      rowActions(rowButton("解除", ask("解除这条拉黑？", () => remove(b.id), "已解除", { danger: false, confirmLabel: "解除" }))),
    ]),
    "黑名单是空的");
}

function banDialog(submit, explanation) {
  const value = input({ id: "ban-value", mono: true, required: true, placeholder: "203.0.113.7 或 198.51.100.0/24" });
  const kind = select({
    id: "ban-kind",
    options: [{ value: "ip", label: "IP 或网段" }, { value: "device", label: "设备 ID" }],
    onchange: (next) => { value.placeholder = next === "ip" ? "203.0.113.7 或 198.51.100.0/24" : "64 位设备 ID"; },
  });
  const note = input({ id: "ban-note" });
  const duration = input({ id: "ban-duration", placeholder: "留空为永久，或 30m、24h、7d" });
  formDialog({
    title: "添加黑名单",
    message: explanation,
    confirmLabel: "拉黑",
    fields: [field("类型", kind), field("内容", value), field("备注", note), field("时长", duration)],
    action: () => submit({ kind: kind.value, value: value.value, note: note.value, duration: duration.value }),
    after: () => { toast("已拉黑", "success"); return refresh(); },
  });
}

function viewBans() {
  const add = () => banDialog((body) => api("POST", wsPath("/bans"), body),
    "立即断开匹配的连接，只在这个工作区生效。拉黑 IP 会影响同一出口后的所有人。设备 ID 由客户端上报，克隆的系统可能共用同一个 ID。");
  return card("黑名单", { action: addButton("添加黑名单", "ban-new", add) },
    list("bans", (query) => api("GET", wsPath("/bans?" + query)),
      (items) => banRows(items, (id) => api("DELETE", wsPath("/bans/" + id)))));
}

function viewConnections() {
  return card("连接历史", {},
    list("connections", (query) => api("GET", wsPath("/connections?" + query)), (items) =>
      dataTable(["主机名", "虚拟 IP", "来源 IP", "设备", "上线", "下线", "收 / 发"],
        items.map((c) => [
          c.hostname,
          monoCell(c.ip),
          monoCell(c.peer),
          monoCell(c.device ? short(c.device) : "—", c.device ?? ""),
          time(c.started_at),
          c.ended_at ? time(c.ended_at) : badge("在线", "success"),
          c.ended_at ? bytes(c.rx_bytes) + " / " + bytes(c.tx_bytes) : "—",
        ]),
        "还没有连接记录")));
}

function auditRows(items) {
  return dataTable(["时间", "操作者", "动作", "对象", "来源"],
    items.map((a) => [
      time(a.at),
      a.actor,
      ACTIONS[a.action] ?? a.action,
      cell(a.target || "—", { mono: true, wrap: true }),
      monoCell(a.source || "—", "代理上报的来源，仅供参考"),
    ]),
    "还没有记录");
}

function viewAudit() {
  return card("审计", {},
    list("audit", (query) => api("GET", wsPath("/audit?" + query)), auditRows));
}

function showToken(name, token) {
  sheet({ title: "复制 Token" }, secretRow({ label: name, secret: token }));
}

function tokenDialog(create, explanation) {
  const name = input({ id: "token-name", required: true, placeholder: "用途，如 ci" });
  const duration = input({ id: "token-duration", placeholder: "留空为永久，或 30m、24h、7d" });
  let created = null;
  formDialog({
    title: "创建 Token",
    message: explanation,
    confirmLabel: "创建",
    fields: [field("名称", name), field("有效时长", duration)],
    action: async () => { created = await create({ name: name.value, duration: duration.value }); },
    after: async () => {
      await refresh();
      showToken(created.name, created.token);
    },
  });
}

function tokensSection(items, create, remove, reveal, explanation) {
  return card("Token", { action: addButton("创建 Token", "token-new", () => tokenDialog(create, explanation)) },
    dataTable(["名称", "创建时间", "到期", "最后使用", "操作"],
      items.map((t) => [
        t.name,
        time(t.created_at),
        t.expires_at ? time(t.expires_at) : "永久",
        time(t.last_used),
        rowActions(
          rowButton("复制", async () => showToken(t.name, (await reveal(t.id)).token)),
          rowButton("删除", ask("删除这个 Token？用它的脚本会立即失效。", () => remove(t.id), "已删除", { confirmLabel: "删除" }), { danger: true })),
      ]),
      "还没有 Token"));
}

async function viewTokens() {
  const items = await api("GET", wsPath("/tokens"));
  return tokensSection(items, (body) => api("POST", wsPath("/tokens"), body), (id) => api("DELETE", wsPath("/tokens/" + id)),
    (id) => api("GET", wsPath("/tokens/" + id + "/secret")),
    "脚本用 Authorization: Bearer 调用接口。权限等同这个工作区的普通管理员，不能增删管理员。");
}

// Adding and changing an administrator are one dialog; without `admin` it is a new one.
function adminDialog(admin) {
  const standing = myWorkspace()?.standing;
  const username = input({ id: "admin-name", required: true, value: admin?.username ?? "", disabled: !!admin });
  const role = select({
    id: "admin-role",
    value: admin?.role,
    options: [{ value: "admin", label: "管理员" }, { value: "owner", label: "owner" }],
  });
  const password = input({ id: "admin-password", type: "password", autocomplete: "new-password" });
  const passwordField = admin
    ? field("新的初始密码", password, { hint: "留空不改。填写后对方下次登录必须修改，当前的登录会被退出。" })
    : field("初始密码", password, { hint: "首次登录时必须修改" });
  // Taking over an account another team also uses is the super administrator's call.
  passwordField.hidden = !!admin?.shared && standing !== "super";
  const attach = !admin && standing === "super" ? checkbox("使用已有账号（不用填密码）", { id: "admin-attach" }) : null;
  if (attach) attach.input.onchange = () => { passwordField.hidden = attach.input.checked; };
  formDialog({
    title: admin ? "修改管理员" : "添加管理员",
    confirmLabel: admin ? "保存" : "添加",
    fields: [field("用户名", username), field("角色", role), passwordField, attach],
    action: async () => {
      if (!admin) {
        const body = { username: username.value, role: role.value };
        if (!passwordField.hidden) body.password = password.value;
        await api("POST", wsPath("/admins"), body);
        return;
      }
      if (!passwordField.hidden && password.value) await api("POST", wsPath("/admins/" + admin.user_id + "/password"), { password: password.value });
      if (role.value !== admin.role) await api("PATCH", wsPath("/admins/" + admin.user_id), { role: role.value });
    },
    after: () => { toast(admin ? "已保存" : "已添加", "success"); return refresh(); },
  });
}

async function viewAdmins() {
  const items = await api("GET", wsPath("/admins"));
  return card("管理员", { action: addButton("添加管理员", "admin-new", () => adminDialog()), hint: "只有 owner 能增删管理员。工作区至少保留一个 owner。" },
    dataTable(["用户名", "角色", "操作"],
      items.map((a) => [
        [a.username, a.shared ? el("span", { class: "muted" }, "（也属于其他工作区）") : null],
        badge(ROLE[a.role], ROLE_TONE[a.role]),
        rowActions(
          rowButton("修改", () => adminDialog(a)),
          rowButton("移除", ask("移除 " + a.username + "？", () => api("DELETE", wsPath("/admins/" + a.user_id)), "已移除", { confirmLabel: "移除" }), { danger: true })),
      ]),
      "还没有管理员"));
}

// ---- System views ----

// Creating and changing a workspace are one dialog; without `workspace` it is a new
// one, and `suggested` is the range to start from.
function workspaceDialog(workspace, suggested) {
  const name = input({ id: "ws-name", required: true, value: workspace?.name ?? "" });
  const cidr = input({ id: "ws-cidr", mono: true, required: true, value: workspace?.cidr ?? suggested });
  const owner = input({ id: "ws-owner", placeholder: "可选" });
  const ownerPassword = input({ id: "ws-owner-password", type: "password", autocomplete: "new-password", placeholder: "首次登录时必须修改" });
  formDialog({
    title: workspace ? "修改工作区" : "创建工作区",
    message: workspace ? null : "每个工作区一张组网，相互隔离，网段可以重叠。owner 留空时可以稍后添加；填已有账号且不填密码，会把这个账号加进来。",
    confirmLabel: workspace ? "保存" : "创建",
    fields: [
      field("名称", name),
      field("网段（/20 到 /30）", cidr, { hint: workspace ? "改网段时所有成员会断开，重连后拿到新地址" : null }),
      !workspace && field("owner 用户名", owner),
      !workspace && field("owner 初始密码", ownerPassword),
    ],
    action: async () => {
      if (workspace) {
        await api("PATCH", "workspaces/" + workspace.id, { name: name.value, cidr: cidr.value });
        return;
      }
      const body = { name: name.value, cidr: cidr.value };
      if (owner.value.trim()) {
        body.owner_username = owner.value;
        if (ownerPassword.value) body.owner_password = ownerPassword.value;
      }
      await api("POST", "workspaces", body);
    },
    after: () => { toast(workspace ? "已保存" : "已创建", "success"); return boot(); },
  });
}

async function viewWorkspaces() {
  const all = await api("GET", "workspaces");
  return card("工作区", { action: addButton("创建工作区", "workspace-new", () => workspaceDialog(undefined, all.suggested_cidr)) },
    dataTable(["名称", "网段", "在线", "累计收 / 发", "创建时间", "操作"],
      all.items.map((w) => [
        w.name,
        monoCell(w.cidr),
        (w.stats?.online ?? 0) + " / " + (w.stats?.capacity ?? 0),
        bytes(w.stats?.rx_bytes) + " / " + bytes(w.stats?.tx_bytes),
        time(w.created_at),
        rowActions(
          rowButton("修改", () => workspaceDialog(w)),
          rowButton("删除", askText({
            title: "删除工作区",
            message: "删除工作区会断开所有成员，并删除它的 Code、记录和只属于它的账号，不能恢复。",
            label: "输入工作区名称确认",
            placeholder: w.name,
            danger: true,
            confirmLabel: "删除",
            ready: (value) => value === w.name,
          }, () => api("DELETE", "workspaces/" + w.id, {}), "已删除", boot), { danger: true })),
      ]),
      "还没有工作区，先创建一个"));
}

async function viewUsers() {
  const [users, workspaces] = await Promise.all([api("GET", "users"), api("GET", "workspaces")]);
  const nameOf = (id) => workspaces.items.find((w) => w.id === id)?.name ?? "?";
  return card("账号", { hint: "普通账号在工作区的“管理员”页添加。" },
    dataTable(["用户名", "身份", "工作区", "待改密码", "创建时间", "操作"],
      users.map((u) => [
        u.username,
        u.is_super ? "超管" : "管理员",
        cell(u.workspaces.map(([id, role]) => nameOf(id) + "（" + ROLE[role] + "）").join("，") || "—", { wrap: true }),
        u.must_change_password ? "是" : "否",
        time(u.created_at),
        u.is_super ? "" : rowActions(
          rowButton("重置密码", askNewPassword("users/" + u.id + "/password")),
          rowButton("删除", ask("删除账号 " + u.username + "？", () => api("DELETE", "users/" + u.id), "已删除", { confirmLabel: "删除" }), { danger: true })),
      ]),
      "没有账号"));
}

function viewGlobalBans() {
  const add = () => banDialog((body) => api("POST", "bans", body), "对所有工作区生效。拉黑的 IP 在 TLS 之前就被丢弃。");
  return card("全局黑名单", { action: addButton("添加黑名单", "ban-new", add) },
    list("sbans", (query) => api("GET", "bans?" + query),
      (items) => banRows(items, (id) => api("DELETE", "bans/" + id))));
}

function viewGlobalAudit() {
  return card("全局审计", {},
    list("saudit", (query) => api("GET", "audit?" + query), auditRows));
}

async function viewGlobalTokens() {
  const items = await api("GET", "tokens");
  return tokensSection(items, (body) => api("POST", "tokens", body), (id) => api("DELETE", "tokens/" + id),
    (id) => api("GET", "tokens/" + id + "/secret"),
    "权限等同超管，可以访问 /metrics。请妥善保管。");
}

async function viewSettings() {
  const settings = await api("GET", "settings");
  const addr = input({ id: "set-addr", mono: true, value: settings.public_addr ?? settings.suggested_public_addr });
  const publicIp = input({ id: "set-public-ip", mono: true, value: settings.public_ip ?? "", placeholder: "留空表示自动解析" });
  const listen = input({ id: "set-listen", mono: true, value: settings.relay_listen ?? settings.suggested_relay_listen });
  const days = input({ id: "set-days", type: "number", min: "1", value: String(settings.history_days) });
  return card("服务设置", {},
    settings.relay_listening_on
      ? notice("中继正在监听 " + settings.relay_listening_on, "ok")
      : notice("中继没有在监听，请检查监听地址", "warn"),
    formOf({ id: "settings-form" }, changes(() => api("PUT", "settings", {
      public_addr: addr.value, public_ip: publicIp.value, relay_listen: listen.value, history_days: Number(days.value),
    }), "已保存"),
      field("对外地址", addr, { hint: "TCP 填写 host:port，WSS 填写 wss://host[:port]/varco/ws。已发出的 Code 仍指向旧地址" }),
      field("对外 IP（可选）", publicIp, { hint: "仅用于 TCP 的 IP 版 Code。留空时自动解析，解析到内网地址时请手动填写" }),
      field("中继监听地址", listen, { hint: "修改时已连接的成员不受影响" }),
      field("连接历史和审计保留天数", days),
      formActions(submitButton("保存"))));
}

function sshKeyDialog() {
  const name = input({ id: "ssh-key-name", placeholder: "留空时用公钥里的备注" });
  const text = input({ id: "ssh-key-text", mono: true, required: true, placeholder: "ssh-ed25519 AAAA…" });
  formDialog({
    title: "添加 SSH 公钥",
    message: "这里只存公钥，私钥请留在自己手里。",
    confirmLabel: "添加",
    fields: [field("名称", name), field("公钥（.pub 文件的内容）", text)],
    action: () => api("POST", "me/ssh-keys", { name: name.value, public_key: text.value }),
    after: () => { toast("已添加", "success"); return refresh(); },
  });
}

async function viewMe() {
  const [sessions, keys] = await Promise.all([api("GET", "me/sessions"), api("GET", "me/ssh-keys")]);
  const changePassword = askText({ title: "修改密码", label: "新密码", type: "password", confirmLabel: "保存" },
    (password) => api("POST", "me/password", { password }), "已修改，其他登录已退出");
  return [
    card("密码", { action: addButton("修改密码", "my-password", changePassword) },
      el("p", { class: "muted" }, "修改后，你在其他地方的登录会被退出。")),
    card("SSH 公钥", { action: addButton("添加公钥", "ssh-key-new", sshKeyDialog), hint: "添加后，复制 Code 时会多出对应的快速援助包、专属下载链接与联合 Code，方便一对一排查问题。" },
      dataTable(["名称", "指纹", "添加时间", "操作"],
        keys.map((k) => [
          k.name,
          monoCell(k.fingerprint),
          time(k.created_at),
          rowActions(rowButton("删除", ask("删除公钥 " + k.name + "？已经发出去的联合 Code 不受影响。", () => api("DELETE", "me/ssh-keys/" + k.id), "已删除", { confirmLabel: "删除" }), { danger: true })),
        ]),
        "还没有添加公钥")),
    card("登录中的会话", {},
      dataTable(["设备", "登录时间", "最近活动", "操作"],
        sessions.map((s) => [
          cell(s.user_agent || "—", { wrap: true }),
          time(s.created_at),
          time(s.last_seen),
          rowActions(rowButton("结束", changes(() => api("DELETE", "me/sessions/" + s.id), "已结束"), { danger: true })),
        ]),
        "")),
  ];
}

const VIEWS = {
  members: viewMembers, codes: viewCodes, bans: viewBans, connections: viewConnections,
  audit: viewAudit, tokens: viewTokens, admins: viewAdmins,
  workspaces: viewWorkspaces, users: viewUsers, sbans: viewGlobalBans, saudit: viewGlobalAudit,
  stokens: viewGlobalTokens, settings: viewSettings, me: viewMe, downloads: viewDownloads,
};

addEventListener("popstate", () => {
  if (!me || me.must_change_password || me.setup_needed) return;
  applyLocation({ replace: true });
  drawApp();
});

boot();
