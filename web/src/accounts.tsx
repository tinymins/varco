import { useState } from "react";
import { api, bytes, href, Load } from "./components";
import { Choice, CopyButton, Edit, Field, Form, Grid, Panel, Remove, time } from "./controls";
import { Checkbox } from "./ui/Checkbox";
import { AppleBanner, StatusTag } from "./ui/Feedback";
import { Button } from "./ui/Button";
import { Modal } from "./ui/Modal";
import type { Stats } from "./records";

interface SettingsData {
  console_url: string | null;
  public_addr: string | null;
  public_ip: string | null;
  relay_listen: string | null;
  relay_listening_on: string | null;
  history_days: number;
  suggested_public_addr: string;
  suggested_relay_listen: string;
}
export function Settings({ setup = false }: { setup?: boolean }) {
  const [saved, setSaved] = useState(false);
  return (
    <Load load={() => api<SettingsData>("settings")}>
      {(s, reload) => {
        const form = (
          <Form
            id={setup ? "setup-form" : "settings-form"}
            action={async (fields) => {
              setSaved(false);
              await api("settings", "PUT", {
                ...fields,
                history_days: setup ? undefined : Number(fields.history_days),
              });
              if (setup) location.reload();
              else {
                setSaved(true);
                reload();
              }
            }}
          >
            {!setup && (
              <AppleBanner tone={s.relay_listening_on ? "notice" : "warning"}>
                {s.relay_listening_on
                  ? "中继正在监听 " + s.relay_listening_on
                  : "中继没有在监听，请检查监听地址"}
              </AppleBanner>
            )}
            <Field
              label="对外地址"
              name="public_addr"
              id={setup ? "setup-addr" : "set-addr"}
              required
              defaultValue={s.public_addr ?? s.suggested_public_addr}
              hint="TCP 填写 host:port，WSS 填写 wss://host[:port]/varco/ws。已发出的 Code 仍指向旧地址。"
            />
            {!setup && (
              <Field
                name="public_ip"
                id="set-public-ip"
                label="对外 IP（可选）"
                defaultValue={s.public_ip ?? ""}
                placeholder="自动解析"
                hint="仅用于 TCP 的 IP 版 Code。解析到内网地址时请手动填写。"
              />
            )}
            <Field
              name="console_url"
              id="set-console-url"
              label="授权控制台地址（可选）"
              type="url"
              defaultValue={s.console_url ?? ""}
              placeholder="https://example.com/varco/"
              hint="填写含部署路径的 HTTPS 地址，留空时从对外地址推导。仅本机可用 HTTP。"
            />
            <Field
              name="relay_listen"
              label="中继监听地址"
              id={setup ? "setup-listen" : "set-listen"}
              required
              defaultValue={s.relay_listen ?? s.suggested_relay_listen}
            />
            {!setup && (
              <Field
                name="history_days"
                id="set-days"
                label="连接历史和审计保留天数"
                type="number"
                min="1"
                required
                defaultValue={s.history_days}
              />
            )}
            {saved && <AppleBanner tone="notice">设置已保存</AppleBanner>}
          </Form>
        );
        return setup ? form : <Panel title="服务设置">{form}</Panel>;
      }}
    </Load>
  );
}

interface Workspace {
  id: number;
  name: string;
  cidr: string;
  created_at: number;
  stats: Stats | null;
}
const workspaces = () => api<{ items: Workspace[]; suggested_cidr: string }>("workspaces");
function EditWorkspace({ workspace, suggested }: { workspace?: Workspace; suggested?: string }) {
  return (
    <Edit
      id={workspace ? undefined : "ws-new"}
      add={!workspace}
      label={workspace ? "修改" : "创建工作区"}
      title={workspace ? "修改工作区" : "创建工作区"}
      description={
        workspace
          ? "修改网段会断开所有成员，重连后将获得新地址。"
          : "每个工作区一张组网，互相隔离。负责人可稍后添加。填写已有账号并留空密码即可关联。"
      }
      action={({ name, cidr, owner_username, owner_password }) =>
        workspace
          ? api("workspaces/" + workspace.id, "PATCH", { name, cidr })
          : api("workspaces", "POST", {
              name,
              cidr,
              owner_username: owner_username || undefined,
              owner_password: owner_password || undefined,
            })
      }
      submit={workspace ? "保存" : "创建"}
      after={() => location.reload()}
    >
      <Field name="name" id="ws-name" label="名称" required defaultValue={workspace?.name} />
      <Field
        name="cidr"
        id="ws-cidr"
        label="网段（/20 到 /30）"
        required
        defaultValue={workspace?.cidr ?? suggested}
      />
      {!workspace && (
        <>
          <Field name="owner_username" id="ws-owner" label="负责人用户名" placeholder="可选" />
          <Field
            name="owner_password"
            id="ws-owner-password"
            label="负责人初始密码"
            type="password"
            autoComplete="new-password"
            placeholder="首次登录时必须修改"
          />
        </>
      )}
    </Edit>
  );
}
export function Workspaces() {
  return (
    <Load load={workspaces}>
      {({ items, suggested_cidr }) => (
        <Panel title="工作区" action={<EditWorkspace suggested={suggested_cidr} />}>
          <Grid
            headers={["名称", "网段", "在线", "累计收 / 发", "创建时间", "操作"]}
            empty="还没有工作区，先创建一个"
            rows={items.map((w) => [
              w.id,
              <a data-route className="quiet-link" href={href("w/" + w.id + "/members")}>
                {w.name}
              </a>,
              <code>{w.cidr}</code>,
              (w.stats?.online ?? 0) + " / " + (w.stats?.capacity ?? 0),
              bytes(w.stats?.rx_bytes) + " / " + bytes(w.stats?.tx_bytes),
              time(w.created_at),
              <>
                <EditWorkspace workspace={w} />
                <Edit
                  label="删除"
                  title="删除工作区"
                  danger
                  description="删除会断开所有成员，移除 Code、记录和仅属于此工作区的账号。此操作无法恢复。"
                  submit="删除"
                  after={() => location.reload()}
                  action={async ({ confirm }) => {
                    if (confirm !== w.name) throw new Error("工作区名称不匹配");
                    await api("workspaces/" + w.id, "DELETE");
                  }}
                >
                  <Field label="输入工作区名称确认" name="confirm" required placeholder={w.name} />
                </Edit>
              </>,
            ])}
          />
        </Panel>
      )}
    </Load>
  );
}
type Role = "admin" | "owner";
export const roles = { super: "超管", owner: "负责人", admin: "管理员" };
interface Admin {
  user_id: number;
  username: string;
  role: Role;
  shared: boolean;
}
interface User {
  id: number;
  username: string;
  workspaces: [number, Role][];
  is_super: boolean;
  must_change_password: boolean;
  created_at: number;
}
function EditAdmin({
  item,
  path,
  superuser,
  reload,
}: {
  item?: Admin;
  path: string;
  superuser: boolean;
  reload: () => void;
}) {
  const [attach, setAttach] = useState(false);
  return (
    <Edit
      label={item ? "修改" : "添加管理员"}
      title={item ? "修改管理员" : "添加管理员"}
      id={item ? undefined : "admin-new"}
      add={!item}
      after={reload}
      action={async ({ username, role, password }) => {
        if (!item) return api(path, "POST", { username, role, password });
        const url = path + "/" + item.user_id;
        if (password) await api(url + "/password", "POST", { password });
        if (role !== item.role) await api(url, "PATCH", { role });
      }}
    >
      <Field
        label="用户名"
        name="username"
        id="admin-name"
        required
        defaultValue={item?.username}
        disabled={!!item}
      />
      <Choice id="admin-role" label="角色" name="role" defaultValue={item?.role ?? "admin"}>
        <option value="admin">管理员</option>
        <option value="owner">负责人</option>
      </Choice>
      {!item && superuser && (
        <Checkbox id="admin-attach" checked={attach} onChange={(e) => setAttach(e.target.checked)}>
          使用已有账号
        </Checkbox>
      )}
      {!attach && (!item?.shared || superuser) && (
        <Field
          label={item ? "重置初始密码" : "初始密码"}
          name="password"
          type="password"
          id="admin-password"
          autoComplete="new-password"
          hint={item ? "留空不改，重置后会退出已有会话，下次登录必须修改密码。" : "首次登录时必须修改密码。"}
        />
      )}
    </Edit>
  );
}
export function Admins({ base, superuser }: { base: string; superuser: boolean }) {
  const path = base + "admins";
  return (
    <Load load={() => api<Admin[]>(path)}>
      {(items, reload) => {
        const props = { path, superuser, reload };
        return (
          <Panel title="管理员" action={<EditAdmin {...props} />} hint="工作区至少保留一位负责人。">
            <Grid
              headers={["用户名", "角色", "操作"]}
              empty="还没有管理员"
              rows={items.map((a) => [
                a.user_id,
                a.username + (a.shared ? "（也属于其他工作区）" : ""),
                <StatusTag>{roles[a.role]}</StatusTag>,
                <>
                  <EditAdmin item={a} {...props} />
                  <Remove
                    label="移除"
                    path={path + "/" + a.user_id}
                    after={reload}
                    message={"移除管理员 " + a.username + "？"}
                  />
                </>,
              ])}
            />
          </Panel>
        );
      }}
    </Load>
  );
}
export function Users() {
  return (
    <Load load={() => Promise.all([api<User[]>("users"), workspaces()])}>
      {([users, { items }], reload) => (
        <Panel title="账号" hint="普通账号在工作区的“管理员”页添加。">
          <Grid
            headers={["用户名", "身份", "工作区", "待改密码", "创建时间", "操作"]}
            empty="没有账号"
            rows={users.map((u) => [
              u.id,
              u.username,
              u.is_super ? "超管" : "管理员",
              u.workspaces
                .map(
                  ([id, role]) => (items.find((w) => w.id === id)?.name ?? "?") + "（" + roles[role] + "）",
                )
                .join("，") || "—",
              u.must_change_password ? "是" : "否",
              time(u.created_at),
              !u.is_super && (
                <>
                  <Edit
                    label="重置密码"
                    description="对方当前的登录会被退出，下次登录必须修改密码。"
                    action={(fields) => api("users/" + u.id + "/password", "POST", fields)}
                    after={reload}
                  >
                    <Field label="新的初始密码" type="password" name="password" autoComplete="new-password" />
                  </Edit>
                  <Remove path={"users/" + u.id} after={reload} message={"删除账号 " + u.username + "？"} />
                </>
              ),
            ])}
          />
        </Panel>
      )}
    </Load>
  );
}

interface Token {
  id: string;
  name: string;
  created_at: number;
  expires_at: number | null;
  last_used: number | null;
}
interface Secret {
  name: string;
  token: string;
}
export function Tokens({ base }: { base: string }) {
  const path = base + "tokens";
  const [secret, setSecret] = useState<Secret>();
  const [error, setError] = useState("");
  async function reveal(item: Token) {
    setError("");
    try {
      setSecret({ name: item.name, ...(await api<{ token: string }>(path + "/" + item.id + "/secret")) });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }
  return (
    <Load load={() => api<Token[]>(path)}>
      {(items, reload) => (
        <Panel
          title={base ? "Token" : "超管 Token"}
          action={
            <Edit
              label="创建 Token"
              add
              id="token-new"
              submit="创建"
              after={reload}
              description={
                base
                  ? "脚本使用 Authorization: Bearer 调用接口，权限等同本工作区的普通管理员，不能增删管理员或审批控制端。"
                  : "权限等同超管，可访问 /metrics。设备授权需要网页登录，请妥善保管。"
              }
              action={async (fields) => setSecret(await api<Secret>(path, "POST", fields))}
            >
              <Field name="name" id="token-name" label="名称" required placeholder="用途，如 CI" />
              <Field
                name="duration"
                id="token-duration"
                label="有效时长"
                placeholder="留空为永久，或 30m、24h、7d"
              />
            </Edit>
          }
        >
          {error && <AppleBanner tone="error">{error}</AppleBanner>}
          <Grid
            headers={["名称", "创建时间", "到期", "最后使用", "操作"]}
            empty="还没有 Token"
            rows={items.map((t) => [
              t.id,
              t.name,
              time(t.created_at),
              t.expires_at ? time(t.expires_at) : "永久",
              time(t.last_used),
              <>
                <Button variant="text" size="small" onClick={() => reveal(t)}>
                  复制
                </Button>
                <Remove
                  path={path + "/" + t.id}
                  after={reload}
                  message="删除此 Token 会立即使使用它的脚本失效。"
                />
              </>,
            ])}
          />
          {secret && (
            <Modal open title="复制 Token" onCancel={() => setSecret(undefined)} footer={null}>
              <div className="secret">
                <div className="toolbar">
                  <strong>{secret.name}</strong>
                  <CopyButton value={secret.token} />
                </div>
                <code>{secret.token}</code>
              </div>
            </Modal>
          )}
        </Panel>
      )}
    </Load>
  );
}
interface Session {
  id: string;
  user_agent: string;
  created_at: number;
  last_seen: number;
}
interface Key {
  id: string;
  name: string;
  fingerprint: string;
  created_at: number;
}
export function Account() {
  const load = () => Promise.all([api<Session[]>("me/sessions"), api<Key[]>("me/ssh-keys")]);
  return (
    <Load load={load}>
      {([sessions, keys], reload) => (
        <>
          <Panel
            title="密码"
            action={
              <Edit
                id="my-password"
                label="修改密码"
                action={(fields) => api("me/password", "POST", fields)}
                after={reload}
              >
                <Field label="新密码" name="password" type="password" autoComplete="new-password" />
              </Edit>
            }
          >
            <p className="muted">修改后，你在其他地方的登录会被退出。</p>
          </Panel>
          <Panel
            title="SSH 公钥"
            hint="添加后，可在复制 Code 时生成对应的快速援助包、专属下载链接与联合 Code。"
            action={
              <Edit
                label="添加公钥"
                title="添加 SSH 公钥"
                add
                id="ssh-key-new"
                description="这里只存公钥，私钥请留在自己手里。"
                action={(fields) => api("me/ssh-keys", "POST", fields)}
                after={reload}
              >
                <Field name="name" id="ssh-key-name" label="名称" placeholder="留空时使用公钥里的备注" />
                <Field
                  name="public_key"
                  id="ssh-key-text"
                  label="公钥（.pub 文件内容）"
                  required
                  placeholder="ssh-ed25519 AAAA…"
                />
              </Edit>
            }
          >
            <Grid
              headers={["名称", "指纹", "添加时间", "操作"]}
              empty="还没有添加公钥"
              rows={keys.map((k) => [
                k.id,
                k.name,
                <code>{k.fingerprint}</code>,
                time(k.created_at),
                <Remove
                  path={"me/ssh-keys/" + k.id}
                  after={reload}
                  message={"删除公钥 " + k.name + "？已发出的联合 Code 不受影响。"}
                />,
              ])}
            />
          </Panel>
          <Panel title="登录中的会话">
            <Grid
              headers={["设备", "登录时间", "最近活动", "操作"]}
              empty="没有活跃会话"
              rows={sessions.map((s) => [
                s.id,
                s.user_agent || "—",
                time(s.created_at),
                time(s.last_seen),
                <Remove path={"me/sessions/" + s.id} after={reload} message="退出此次登录？" label="结束" />,
              ])}
            />
          </Panel>
        </>
      )}
    </Load>
  );
}
