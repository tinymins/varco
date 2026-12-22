"use strict";
// The public download page: every client this server carries, with the one for this
// computer up front. When opened with `?id=<ticket>` (or legacy `#varco://…`), serves
// pre-configured quick-support packages using short revocable ticket IDs.

const ROWS = [
  { os: "windows", name: "Windows", note: "双击运行，同意系统授权即可连接" },
  { os: "macos", name: "macOS", note: "解压后打开，输入系统密码即可连接" },
  { os: "linux", name: "Linux 桌面", note: "chmod +x 后打开并授权" },
  { os: "linux-cli", name: "Linux 无界面", note: "命令行客户端，静态链接" },
];
const CPUS = [["x64", "x86-64"], ["arm64", "ARM"]];

// Same rules as the website. Anything unrecognised, such as a phone, gets no suggestion:
// there is no build to offer it.
function detectOs() {
  const text = (navigator.userAgent + " " + (navigator.platform || "")).toLowerCase();
  if (/android|iphone|ipad|ipod/.test(text)) return null;
  // iPadOS asks for desktop sites and calls itself a Mac; only touch gives it away.
  if (text.includes("mac") && navigator.maxTouchPoints > 1) return null;
  if (text.includes("windows") || text.includes("win32")) return "windows";
  if (text.includes("mac")) return "macos";
  if (text.includes("linux")) return "linux";
  return null;
}

// Browsers on Macs always claim Intel, and most Macs in use are not.
function guessCpu(os) {
  const text = (navigator.userAgent + " " + (navigator.platform || "")).toLowerCase();
  if (/aarch64|arm64/.test(text) || os === "macos") return "arm64";
  return "x64";
}

function readAssistQuery() {
  const id = new URLSearchParams(location.search).get("id")?.trim();
  if (id) return { ticket: id };
  try {
    const raw = decodeURIComponent(location.hash.replace(/^#/, "")).trim();
    if (!raw) return null;
    return raw.startsWith("varco://") ? { code: raw } : { ticket: raw };
  } catch {
    return null;
  }
}

function hrefFor(client, assistTicket) {
  if (assistTicket) {
    return "downloads/assist/" + encodeURIComponent(assistTicket) + "/" + encodeURIComponent(client.file);
  }
  return "downloads/" + client.file;
}

function suggestion(client, row, assistTicket) {
  const label = assistTicket
    ? "下载 " + row.name + " 协助程序（" + client.arch + "）"
    : "下载 " + row.name + (row.os === "linux" ? "版（" : " 版（") + client.arch + "）";
  // Omit `download="<name>"` in assist mode so the browser always uses the server's
  // Content-Disposition filename (critical for signed `varco-assist-<ticket>.exe`).
  const attrs = {
    class: "btn btn-primary dl-main",
    id: "dl-main",
    href: hrefFor(client, assistTicket),
    download: assistTicket ? undefined : client.file,
  };
  return el("div", { class: "dl-suggest" },
    el("a", attrs, label),
    el("span", { class: "muted" }, bytes(client.size)));
}

function matrix(clients, os, cpu, assistTicket) {
  const cell = (row, key) => {
    const client = clients.find((c) => c.os === row.os && c.cpu === key);
    if (!client) return el("span", { class: "dl-none" }, "—");
    return el("a", {
      class: cx("dl-cell", row.os === os && key === cpu && "is-current"),
      href: hrefFor(client, assistTicket),
      download: assistTicket ? undefined : client.file,
      title: client.file,
    }, el("strong", {}, client.arch), el("span", {}, bytes(client.size)));
  };
  return el("div", { class: "dl-matrix", id: "dl-matrix" },
    el("div", { class: "dl-line dl-head" },
      el("span", {}, "平台"), CPUS.map(([, label]) => el("span", {}, label)), el("span", {}, "说明")),
    ROWS.filter((row) => clients.some((c) => c.os === row.os)).map((row) =>
      el("div", { class: cx("dl-line", row.os === os && "is-current") },
        el("div", { class: "dl-platform" }, el("strong", {}, row.name), row.os === os && el("span", { class: "dl-tag" }, "当前系统")),
        CPUS.map(([key]) => cell(row, key)),
        el("span", { class: "muted dl-note" }, row.note))));
}

function draw(catalog, os, cpu, assist) {
  const { site, version, clients } = catalog;
  const best = clients.find((c) => c.os === os && c.cpu === cpu);
  const row = ROWS.find((r) => r.os === os);
  const isAssist = Boolean(assist);

  if (assist?.error) {
    document.getElementById("root").replaceChildren(el("div", { class: "dl-page" },
      el("header", { class: "dl-top" }, el("span", { class: "dl-home" }, logo())),
      el("section", { class: "dl-hero" },
        el("h1", {}, "远程协助链接不可用"),
        el("p", { class: "notice notice-warn" }, assist.error))));
    return;
  }

  const ticket = assist?.ticket ?? null;
  document.getElementById("root").replaceChildren(el("div", { class: "dl-page" },
    el("header", { class: "dl-top" },
      isAssist ? el("span", { class: "dl-home" }, logo()) : el("a", { href: "./", class: "dl-home" }, logo()),
      !isAssist && el("a", { href: "./", class: "muted" }, "管理后台 →")),
    el("section", { class: "dl-hero" },
      el("h1", {}, isAssist ? "下载远程协助程序" : "下载 varco 客户端"),
      el("p", { class: "muted" }, isAssist
        ? "无需安装，下载后直接打开即可进入一对一问题调试，无需填写任何配置。"
        : "一个文件，不用安装。打开后粘贴管理员发来的 Code 就能入网。"),
      best && suggestion(best, row, ticket)),
    clients.length
      ? el("section", {},
        el("h2", { class: "dl-title" }, isAssist ? "其他系统版本" : "全部版本", el("span", { class: "muted" }, "版本 " + version)),
        matrix(clients, os, cpu, ticket))
      : el("p", { class: "notice notice-warn" }, "这台服务端尚未放入客户端文件，请联系工程师直接发送协助程序。"),
    !isAssist && el("p", { class: "dl-more" },
      el("a", { href: site, target: "_blank", rel: "noopener noreferrer" }, "官网和使用说明 ↗"))));
}

async function prepareAssist(payload) {
  const response = await fetch("api/downloads/prepare", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) return { error: body.error || ("请求失败（" + response.status + "）") };
  return { ticket: body.ticket };
}

async function start() {
  const query = readAssistQuery();
  const [catalogResponse, assist] = await Promise.all([
    fetch("api/downloads"),
    query ? prepareAssist(query) : Promise.resolve(null),
  ]);
  if (!catalogResponse.ok) throw new Error("请求失败（" + catalogResponse.status + "）");
  const catalog = await catalogResponse.json();
  const os = detectOs();
  let cpu = guessCpu(os);
  draw(catalog, os, cpu, assist);
  // Chromium hides the real architecture from the user agent but will tell if asked.
  if (!os || !navigator.userAgentData?.getHighEntropyValues) return;
  const { architecture } = await navigator.userAgentData.getHighEntropyValues(["architecture"]);
  const real = { arm: "arm64", x86: "x64" }[architecture];
  if (real && real !== cpu) {
    cpu = real;
    draw(catalog, os, cpu, assist);
  }
}

addEventListener("hashchange", () => {
  start().catch((error) => {
    document.getElementById("root").replaceChildren(
      el("div", { class: "dl-page" }, el("p", { class: "notice notice-warn" }, error.message)));
  });
});

start().catch((error) => {
  document.getElementById("root").replaceChildren(
    el("div", { class: "dl-page" }, el("p", { class: "notice notice-warn" }, error.message)));
});
