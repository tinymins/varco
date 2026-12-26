import { createRoot } from "react-dom/client";
import { useEffect, useReducer, type MouseEvent, type ReactNode } from "react";
import {
  Activity,
  Ban,
  Blocks,
  ChevronDown,
  CircleUserRound,
  Download,
  Fingerprint,
  History,
  KeyRound,
  LogOut,
  Network,
  ScrollText,
  Settings2,
  ShieldCheck,
  UserCog,
  Users,
  type LucideIcon,
} from "lucide-react";
import { api, Appearance, Brand, ClientList, getCatalog, href, Load, root } from "./components";
import { Field, Form, Panel } from "./controls";
import { Account, Admins, roles, Settings, Tokens, Users as UserList, Workspaces } from "./accounts";
import { AuditLog, Bans, Connections, Members } from "./records";
import { Codes } from "./codes";
import { Devices } from "./devices";
import { AppleBanner } from "./ui/Feedback";
import { Button } from "./ui/Button";
import { Dropdown } from "./ui/Dropdown";

interface Me {
  username: string;
  is_super: boolean;
  setup_needed: boolean;
  must_change_password: boolean;
  workspaces: { name: string; id: number; standing: keyof typeof roles }[];
}

function Gate({ title, hint, children }: { title: string; hint: string; children: ReactNode }) {
  return (
    <main className="gate">
      <header className="toolbar">
        <Brand />
        <Appearance />
      </header>
      <section className="login">
        <h1>{title}</h1>
        <p className="muted">{hint}</p>
        {children}
      </section>
      <a href={href("downloads")} className="quiet-link">
        <Download size={16} />
        下载客户端
      </a>
    </main>
  );
}
async function logout() {
  try {
    await api("logout", "POST");
    location.replace(href());
  } catch (e) {
    window.alert(e instanceof Error ? e.message : String(e));
  }
}
function Login() {
  return (
    <Gate title="登录管理后台" hint="使用 Varco 管理员账号登录。">
      <Form
        id="login-form"
        submit="登录"
        action={(fields) => api("login", "POST", fields)}
        after={() => location.reload()}
      >
        <Field name="username" label="用户名" autoComplete="username" required />
        <Field name="password" label="密码" type="password" autoComplete="current-password" />
      </Form>
    </Gate>
  );
}
function Downloads() {
  return (
    <Load load={getCatalog}>
      {(catalog) => (
        <Panel title={"下载客户端 · v" + catalog.version}>
          <ClientList catalog={catalog} />
        </Panel>
      )}
    </Load>
  );
}
type Tab = [string, string, LucideIcon, ReactNode];
function Console({ me }: { me: Me }) {
  // Lists replace the current query in place. Only navigation should remount the content.
  const [navigation, refreshRoute] = useReducer((n: number) => n + 1, 0);
  useEffect(() => {
    window.addEventListener("popstate", refreshRoute);
    return () => window.removeEventListener("popstate", refreshRoute);
  }, []);
  function navigate(target: string) {
    if (target === location.href) return;
    history.pushState(null, "", target);
    refreshRoute();
  }
  function followLink(event: MouseEvent) {
    if (event.defaultPrevented || event.button !== 0) return;
    if (event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
    if (!(event.target instanceof Element)) return;
    const link = event.target.closest<HTMLAnchorElement>("a[data-route]");
    if (!link || link.target || link.hasAttribute("download") || !link.href.startsWith(root.href)) return;
    event.preventDefault();
    navigate(link.href);
  }

  const path = location.pathname.slice(root.pathname.length).replace(/\/+$/, "");
  const url =
    !path && location.hash.startsWith("#/") ? new URL(location.hash.slice(2), root) : new URL(location.href);
  const [scope, segment, sub] = url.pathname.slice(root.pathname.length).split("/");
  const firstWorkspace = me.workspaces[0];
  const home = firstWorkspace ? "w/" + firstWorkspace.id + "/members" : me.is_super ? "system/workspaces" : "";
  const ws =
    scope === "w"
      ? me.workspaces.find((w) => String(w.id) === segment)
      : scope === "system" && me.is_super
        ? undefined
        : firstWorkspace;
  const system = !ws && me.is_super;
  const base = ws ? "w/" + ws.id + "/" : "";
  const prefix = system ? "system/" : base;
  const workspaceTabs: Tab[] = [
    ["members", "在线成员", Activity, <Members base={base} />],
    ["codes", "Code", Fingerprint, <Codes base={base} />],
    ["devices", "设备授权", ShieldCheck, <Devices base={base} />],
    ["bans", "黑名单", Ban, <Bans base={base} />],
    ["connections", "连接历史", History, <Connections base={base} />],
    ["audit", "审计", ScrollText, <AuditLog base={base} />],
    ["tokens", "Token", KeyRound, <Tokens base={base} />],
  ];
  if (ws?.standing !== "admin")
    workspaceTabs.push(["admins", "管理员", UserCog, <Admins base={base} superuser={me.is_super} />]);
  const systemTabs: Tab[] = [
    ["workspaces", "工作区", Blocks, <Workspaces />],
    ["users", "账号", Users, <UserList />],
    ["bans", "全局黑名单", Ban, <Bans base="" />],
    ["audit", "全局审计", ScrollText, <AuditLog base="" />],
    ["tokens", "超管 Token", KeyRound, <Tokens base="" />],
    ["settings", "服务设置", Settings2, <Settings />],
  ];
  const tabs = system ? systemTabs : ws ? workspaceTabs : [];
  const personal: Tab[] = [
    ["downloads", "下载客户端", Download, <Downloads />],
    ["me", "我的账号设置", CircleUserRound, <Account />],
  ];
  const requested =
    scope === "w"
      ? sub
      : scope === "system"
        ? segment?.replace(/^s(bans|tokens|audit)$/, "$1")
        : scope === "me"
          ? "me"
          : url.searchParams.get("tab") === "downloads"
            ? "downloads"
            : "";
  const active = [...tabs, ...personal].find(([key]) => key === requested) ?? tabs[0];
  const address = (key: string) => href(!prefix && key === "downloads" ? "?tab=downloads" : prefix + key);
  const unauthorized = (scope === "w" && !ws) || (scope === "system" && !system);
  const name = ws?.name ?? (system ? "系统管理" : "个人账号");
  useEffect(() => {
    if (!unauthorized && active) {
      const target = new URL(address(active[0]));
      for (const key of ["q", "offset", "request"]) {
        const value = url.searchParams.get(key);
        if (value && (key !== "request" || active[0] === "devices")) target.searchParams.set(key, value);
      }
      if (target.href !== location.href) history.replaceState(null, "", target);
    }

    document.title = [active?.[1], name, "Varco"].filter(Boolean).join(" · ");
    document.querySelector("nav [aria-current]")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [navigation]);
  function nav(items: Tab[]) {
    return items.map(([key, label, Icon]) => (
      <a
        data-route
        href={address(key)}
        key={key}
        data-tab={key}
        aria-current={active?.[0] === key ? "page" : undefined}
      >
        <Icon size={17} />
        {label}
      </a>
    ));
  }
  return (
    <div className="shell" onClick={followLink}>
      <header className="topbar">
        <a data-route href={href(home)}>
          <Brand />
        </a>
        <Dropdown
          menu={{
            items: [
              ...(me.is_super
                ? [
                    {
                      key: "system",
                      label: "系统管理",
                      icon: <Settings2 size={16} />,
                      onClick: () => navigate(href("system/workspaces")),
                    },
                    { type: "divider" as const },
                  ]
                : []),
              ...me.workspaces.map((w) => ({
                key: String(w.id),
                label: w.name + " · " + roles[w.standing],
                icon: <Network size={15} />,
                onClick: () => navigate(href("w/" + w.id + "/members")),
              })),
            ],
          }}
        >
          <Button
            id="user-menu"
            className="scope"
            variant="text"
            disabled={!me.is_super && !me.workspaces.length}
          >
            <span>{name}</span>
            <ChevronDown size={15} />
          </Button>
        </Dropdown>
        <div className="spacer" />
        <Appearance />
        <a data-route className="account-link" href={address("me")} title={me.username}>
          <CircleUserRound size={18} />
          <span>{me.username}</span>
        </a>
        <Button id="logout" variant="text" title="退出" aria-label="退出" shape="circle" onClick={logout}>
          <LogOut size={16} />
        </Button>
      </header>
      <div className="layout">
        <nav>
          {nav(tabs)}
          <hr />
          {nav(personal)}
        </nav>
        <main id="content" key={navigation}>
          {unauthorized ? (
            <AppleBanner tone="warning">此账号无权访问该区域。请切换账号或工作区。</AppleBanner>
          ) : (
            (active?.[3] ?? <AppleBanner tone="info">你的账号还没有加入任何工作区，请联系超管。</AppleBanner>)
          )}
        </main>
      </div>
    </div>
  );
}
function App() {
  const load = async () => {
    const response = await fetch(href("api/me"));
    if (response.status === 401) return null;
    if (!response.ok) throw new Error("请求失败（" + response.status + "）");
    return (await response.json()) as Me;
  };
  return (
    <Load load={load}>
      {(me) => {
        if (!me) return <Login />;
        if (me.must_change_password)
          return (
            <Gate title="请先修改密码" hint="首次登录或密码重置后，需要设置新密码。">
              <Form
                id="password-form"
                action={(fields) => api("me/password", "POST", fields)}
                after={() => location.reload()}
              >
                <Field
                  label="新密码"
                  id="new-password"
                  name="password"
                  type="password"
                  autoComplete="new-password"
                />
              </Form>
              <Button variant="text" onClick={logout}>
                退出
              </Button>
            </Gate>
          );
        if (me.setup_needed)
          return (
            <Gate title="初始化服务" hint="客户端通过对外地址连接中继。保存后中继开始监听。">
              <Settings setup />
            </Gate>
          );
        return <Console me={me} />;
      }}
    </Load>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
