import {
  Laptop,
  Moon,
  Sun,
  ArrowUpRight,
  Download,
  Monitor,
  Terminal,
  AppWindow,
  Command,
} from "lucide-react";
import { useState, useEffect, type ReactNode } from "react";
import { SegmentedControl } from "./ui/SegmentedControl";
import { AppleBanner, Spinner } from "./ui/Feedback";
import "./style.css";

// The module and the API share a prefix, including on a nested console route.
export const root = new URL(/* @vite-ignore */ ".", import.meta.url);
export const href = (path = "") => new URL(path, root).href;
export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export async function api<T = void>(path: string, method = "GET", data?: unknown): Promise<T> {
  const response = await fetch(
    href("api/" + path),
    method === "GET"
      ? {}
      : {
          method,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(data ?? {}),
        },
  );
  if (response.status === 401 && path !== "me" && path !== "login" && !path.startsWith("downloads")) {
    location.reload();
  }
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(body?.error ?? "请求失败（" + response.status + "）");
  }
  const text = await response.text();
  return JSON.parse(text || "null");
}

export function Load<T>({
  load,
  children,
  interval,
}: {
  load: () => Promise<T>;
  children: (data: T, reload: () => void) => ReactNode;
  interval?: number;
}) {
  const [version, setVersion] = useState(0);
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const reload = () => setVersion((v) => v + 1);
  useEffect(() => {
    let active = true;
    const timer =
      interval &&
      setInterval(() => {
        if (document.visibilityState === "visible") reload();
      }, interval);
    load().then(
      (value) => {
        if (active) {
          setData(value);
          setError("");
        }
      },
      (e) => {
        if (active) setError(errorText(e));
      },
    );
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [version, interval]);
  if (error)
    return (
      <AppleBanner tone="error">
        {error}{" "}
        <button type="button" className="underline" onClick={reload}>
          重试
        </button>
      </AppleBanner>
    );
  return data === undefined ? (
    <div className="loading" role="status">
      <Spinner /> 正在加载
    </div>
  ) : (
    children(data, reload)
  );
}

export function Brand() {
  return (
    <span className="brand">
      <svg viewBox="0 0 32 32" aria-hidden="true">
        <rect width="32" height="32" rx="8" fill="currentColor" />
        <path
          d="M8 9l8 15 8-15"
          stroke="var(--accent-contrast)"
          strokeWidth="3"
          strokeLinecap="round"
          strokeLinejoin="round"
          fill="none"
        />
        <circle cx="16" cy="9" r="2.4" fill="var(--accent-contrast)" />
      </svg>
      varco
    </span>
  );
}
const themeKey = "varco.theme";
function readTheme() {
  try {
    const value = localStorage.getItem(themeKey);
    if (value === "light" || value === "dark") return value;
  } catch {}
  return "system";
}
const systemDark = matchMedia("(prefers-color-scheme: dark)");
function applyTheme(theme: string) {
  document.documentElement.dataset.theme =
    theme === "system" ? (systemDark.matches ? "dark" : "light") : theme;
}
applyTheme(readTheme());
systemDark.addEventListener("change", () => applyTheme(readTheme()));
export function Appearance() {
  const [theme, setTheme] = useState(readTheme);
  return (
    <SegmentedControl
      className="appearance"
      value={theme}
      options={[
        {
          value: "system",
          label: (
            <span title="跟随系统">
              <Laptop size={16} aria-label="跟随系统" />
            </span>
          ),
        },
        {
          value: "light",
          label: (
            <span title="浅色">
              <Sun size={16} aria-label="浅色" />
            </span>
          ),
        },
        {
          value: "dark",
          label: (
            <span title="深色">
              <Moon size={16} aria-label="深色" />
            </span>
          ),
        },
      ]}
      onChange={(value) => {
        setTheme(value);
        applyTheme(value);
        try {
          localStorage.setItem(themeKey, value);
        } catch {}
      }}
    />
  );
}

export function bytes(count = 0) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (count >= 1024 && i < units.length - 1) {
    count /= 1024;
    i++;
  }
  return (i ? count.toFixed(1) : count) + " " + units[i];
}

export interface Client {
  os: string;
  cpu: string;
  file: string;
  size: number;
  platform: string;
  arch: string;
}
export interface Catalog {
  site: string;
  clients: Client[];
  version: string;
}
export interface Prepared {
  ticket: string;
  has_ssh_pubkey: boolean;
}
export const getCatalog = () => api<Catalog>("downloads");
export const prepare = (payload: { ticket: string } | { code: string }) =>
  api<Prepared>("downloads/prepare", "POST", payload);
export const downloadPath = (file: string, ticket?: string) =>
  href(
    "downloads/" + (ticket ? "assist/" + encodeURIComponent(ticket) + "/" : "") + encodeURIComponent(file),
  );

const platforms = [
  ["windows", "Windows", AppWindow, "双击运行，同意授权即可连接"],
  ["macos", "macOS", Command, "解压后打开，输入系统密码即可连接"],
  ["linux", "Linux 桌面", Monitor, "执行 chmod +x 后打开并授权"],
  ["linux-cli", "Linux 无界面", Terminal, "静态链接的命令行客户端"],
] as const;
export function ClientList({
  catalog,
  ticket,
  os,
  cpu,
}: {
  catalog: Catalog;
  ticket?: string;
  os?: string;
  cpu?: string;
}) {
  return (
    <>
      {catalog.clients.length ? (
        <div className="matrix" id="dl-matrix">
          {platforms.map(([key, label, Icon, note]) => {
            const builds = catalog.clients.filter((c) => c.os === key);
            if (!builds.length) return null;
            return (
              <div key={key} className="platform">
                <Icon size={22} />
                <div>
                  <strong>{label}</strong>
                  <p className="muted">{note}</p>
                </div>
                <div className="files">
                  {builds.map((c) => (
                    <a
                      key={c.file}
                      title={c.file}
                      className={c.os === os && c.cpu === cpu ? "recommended" : ""}
                      href={downloadPath(c.file, ticket)}
                      download={ticket ? undefined : c.file}
                    >
                      <span>
                        {c.arch}
                        <small>{bytes(c.size)}</small>
                      </span>
                      <Download size={16} />
                    </a>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <AppleBanner tone="warning">服务端尚未提供客户端文件，请联系管理员。</AppleBanner>
      )}
      {!ticket && (
        <a className="quiet-link" href={catalog.site} target="_blank" rel="noopener noreferrer">
          官网和使用说明 <ArrowUpRight size={15} />
        </a>
      )}
    </>
  );
}
