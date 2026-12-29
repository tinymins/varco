import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Download, ArrowRight } from "lucide-react";
import {
  Brand,
  Appearance,
  ClientList,
  bytes,
  downloadPath,
  getCatalog,
  href,
  Load,
  prepare,
} from "./components";

function platform() {
  const text = (navigator.userAgent + " " + navigator.platform).toLowerCase();
  if (/android|iphone|ipad|ipod/.test(text) || (text.includes("mac") && navigator.maxTouchPoints > 1)) return;
  if (/windows|win32/.test(text)) return "windows";
  if (text.includes("mac")) return "macos";
  if (text.includes("linux")) return "linux";
}
function guessArch(os?: string) {
  const text = (navigator.userAgent + " " + navigator.platform).toLowerCase();
  if (os === "macos" || /aarch64|arm64/.test(text)) return "arm64";
  // navigator.platform can be Win32 even on a 64-bit system.
  if (os === "windows" && !/win64|wow64|x64|x86_64|amd64/.test(text)) return "x86";
  return "x64";
}
function invitation() {
  const ticket = new URLSearchParams(location.search).get("id")?.trim();
  if (ticket) return { ticket };
  let raw;
  try {
    raw = decodeURIComponent(location.hash.slice(1)).trim();
  } catch {
    throw new Error("下载链接格式有误，请重新获取。");
  }
  if (raw) return raw.startsWith("varco://") ? { code: raw } : { ticket: raw };
}
function Downloads() {
  const os = platform();
  const [cpu, setCpu] = useState(() => guessArch(os));
  useEffect(() => {
    const { userAgentData } = navigator as Navigator & {
      userAgentData?: {
        getHighEntropyValues(keys: string[]): Promise<{ architecture?: string; bitness?: string; wow64?: boolean }>;
      };
    };
    userAgentData
      ?.getHighEntropyValues(["architecture", "bitness", "wow64"])
      .then(({ architecture, bitness, wow64 }) => {
        if (architecture === "arm") setCpu("arm64");
        else if (architecture === "x86") {
          if (os !== "windows" || bitness === "64" || wow64) setCpu("x64");
          else if (bitness === "32") setCpu("x86");
        }
      })
      .catch(() => {});
  }, [os]);
  const load = async () => {
    const payload = invitation();
    return Promise.all([getCatalog(), payload ? prepare(payload) : null]);
  };
  return (
    <main className="download-page">
      <header className="toolbar">
        <Brand />
        <Appearance />
      </header>
      <Load load={load}>
        {([catalog, inv]) => {
          const best = catalog.clients.find((c) => c.os === os && c.cpu === cpu);
          const title = !inv ? "下载 Varco 客户端" : inv.has_ssh_pubkey ? "下载远程协助被控端" : "下载入网包";
          const desc = !inv
            ? "无需安装。打开客户端，粘贴管理员发来的 Code 即可入网。"
            : inv.has_ssh_pubkey
              ? "打开后将自动入网并开启 SSH，允许持有对应私钥的工程师远程连接这台电脑。请确认协助方可信。"
              : "打开后将自动入网，无需填写 Code，不会自动开启 SSH。";
          return (
            <>
              <section className="hero">
                <span className="version">Varco · v{catalog.version}</span>
                <h1>{title}</h1>
                <p>{desc}</p>
                {best && (
                  <a
                    className="main-download"
                    id="dl-main"
                    href={downloadPath(best.file, inv?.ticket)}
                    download={inv ? undefined : best.file}
                  >
                    <Download size={19} /> 下载 {best.platform}{" "}
                    {inv ? (inv.has_ssh_pubkey ? "被控端" : "入网包") : "版"} · {best.arch}
                    <span>{bytes(best.size)}</span>
                  </a>
                )}
              </section>
              <div className="toolbar">
                <h2>{best ? "全部版本" : "选择系统版本"}</h2>
                {!inv && (
                  <a className="quiet-link" href={href()}>
                    管理后台
                    <ArrowRight size={15} />
                  </a>
                )}
              </div>
              <ClientList catalog={catalog} ticket={inv?.ticket} os={os} cpu={cpu} />
            </>
          );
        }}
      </Load>
    </main>
  );
}
const root = createRoot(document.getElementById("root")!);
function render() {
  root.render(<Downloads key={location.hash} />);
}
window.addEventListener("hashchange", render);
render();
