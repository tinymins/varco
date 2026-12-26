import { useState } from "react";
import { api, bytes, Load } from "./components";
import { Choice, Edit, Field, Grid, List, Panel, Remove, short, time } from "./controls";
import { StatusTag } from "./ui/Feedback";
import { Activity, ArrowDownUp, Network } from "lucide-react";

export type Stats = { online: number; capacity: number; rx_bytes: number; tx_bytes: number };
interface Overview {
  workspace: { name: string; cidr: string };
  stats: Stats | null;
}
interface Machine {
  id: string;
  hostname: string;
  ip: string;
  peer: string | null;
  device: string | null;
  rx_bytes: number;
  tx_bytes: number;
}
interface Member extends Machine {
  code: string | null;
  since: number;
}
interface Connection extends Machine {
  started_at: number;
  ended_at: number | null;
}
interface Kicked {
  client: string;
  hostname: string;
  at: number;
}
interface Ban {
  id: string;
  kind: string;
  value: string;
  created_at: number;
  expires_at: number | null;
  note: string;
}
interface Audit {
  id: number;
  action: string;
  actor: string;
  source: string;
  target: string;
  at: number;
}

export function Members({ base }: { base: string }) {
  const load = () =>
    Promise.all([
      api<Overview>(base.slice(0, -1)),
      api<{ items: Member[] }>(base + "members?limit=500"),
      api<Kicked[]>(base + "kicked"),
    ]);
  return (
    <Load load={load} interval={5000}>
      {([{ workspace, stats }, { items }, kicked], refresh) => (
        <>
          <div className="metrics">
            <div>
              <small>
                <Network size={16} />
                工作区网段
              </small>
              <strong>{workspace.cidr}</strong>
            </div>
            <div>
              <small>
                <Activity size={16} />
                在线成员 / 容量
              </small>
              <strong>
                {stats?.online ?? 0} / {stats?.capacity ?? 0}
              </strong>
            </div>
            <div>
              <small>
                <ArrowDownUp size={16} />
                累计收发 · 重启清零
              </small>
              <strong>
                {bytes(stats?.rx_bytes)} / {bytes(stats?.tx_bytes)}
              </strong>
            </div>
          </div>
          <Panel
            title="在线成员"
            hint="踢出会断开本次连接，对方仍可用有效 Code 重连。若要阻止后续连接，请删除 Code 并拉黑设备。"
          >
            <Grid
              headers={["主机名", "虚拟 IP", "来源 IP", "设备", "Code", "上线时间", "收 / 发", "操作"]}
              empty="现在没有人在线"
              rows={items.map((m) => [
                m.id,
                m.hostname,
                <code>{m.ip}</code>,
                m.peer ?? "—",
                m.device ? short(m.device) : "未知设备",
                short(m.code),
                time(m.since),
                bytes(m.rx_bytes) + " / " + bytes(m.tx_bytes),
                <>
                  <Remove
                    label="踢出"
                    method="POST"
                    path={base + "members/kick"}
                    body={{ id: m.id }}
                    message={"踢出 " + m.hostname + "？"}
                    after={refresh}
                  />
                  {m.device && (
                    <Remove
                      label="拉黑设备"
                      method="POST"
                      path={base + "bans"}
                      body={{ kind: "device", value: m.device, note: m.hostname }}
                      message={"拉黑 " + m.hostname + "？克隆的系统可能共用同一个设备 ID。"}
                      after={refresh}
                    />
                  )}
                  {m.peer && (
                    <Remove
                      label="拉黑 IP"
                      method="POST"
                      path={base + "bans"}
                      body={{ kind: "ip", value: m.peer, note: m.hostname }}
                      message={"拉黑 " + m.peer + "？此工作区同一出口的连接都会断开。"}
                      after={refresh}
                    />
                  )}
                </>,
              ])}
            />
          </Panel>
          {!!kicked.length && (
            <Panel title="已踢出" hint="记录保留 7 天。解除后，仍在运行的客户端会自动重连。">
              <Grid
                headers={["主机名", "时间", "操作"]}
                empty=""
                rows={kicked.map((k) => [
                  k.client,
                  k.hostname,
                  time(k.at),
                  <Remove
                    label="解除"
                    path={base + "kicked/" + encodeURIComponent(k.client)}
                    after={refresh}
                    message="允许此设备重新连接？"
                    danger={false}
                  />,
                ])}
              />
            </Panel>
          )}
        </>
      )}
    </Load>
  );
}
export function Connections({ base }: { base: string }) {
  return (
    <List<Connection> title="连接历史" path={base + "connections"}>
      {(items) => (
        <Grid
          headers={["主机名", "虚拟 IP", "来源 IP", "设备", "上线", "下线", "收 / 发"]}
          empty="还没有连接记录"
          rows={items.map((c) => [
            c.id,
            c.hostname,
            c.ip,
            c.peer,
            short(c.device),
            time(c.started_at),
            c.ended_at ? time(c.ended_at) : <StatusTag tone="positive">在线</StatusTag>,
            c.ended_at ? bytes(c.rx_bytes) + " / " + bytes(c.tx_bytes) : "—",
          ])}
        />
      )}
    </List>
  );
}
export function Bans({ base }: { base: string }) {
  const [ip, setIp] = useState(true);
  const path = base + "bans";
  return (
    <List<Ban>
      title={base ? "黑名单" : "全局黑名单"}
      path={path}
      action={(refresh) => (
        <Edit
          label="添加黑名单"
          id="ban-new"
          add
          submit="拉黑"
          after={refresh}
          description={
            base
              ? "只在此工作区生效。拉黑 IP 会影响同一出口的所有人。克隆的系统可能共用设备 ID。"
              : "对所有工作区生效，拉黑的 IP 会在 TLS 之前被拦截。"
          }
          action={(fields) => api(path, "POST", fields)}
        >
          <Choice
            label="类型"
            id="ban-kind"
            name="kind"
            value={ip ? "ip" : "device"}
            onChange={(e) => setIp(e.target.value === "ip")}
          >
            <option value="ip">IP 或网段</option>
            <option value="device">设备 ID</option>
          </Choice>
          <Field
            label="内容"
            id="ban-value"
            name="value"
            required
            placeholder={ip ? "203.0.113.7 或 198.51.100.0/24" : "64 位设备 ID"}
          />
          <Field label="备注" id="ban-note" name="note" />
          <Field label="时长" id="ban-duration" name="duration" placeholder="留空为永久，或 30m、24h、7d" />
        </Edit>
      )}
    >
      {(items, refresh) => (
        <Grid
          headers={["类型", "内容", "备注", "到期", "时间", "操作"]}
          empty="黑名单是空的"
          rows={items.map((b) => [
            b.id,
            b.kind === "ip" ? "IP" : "设备",
            b.kind === "ip" ? b.value : short(b.value),
            b.note || "—",
            b.expires_at ? time(b.expires_at) : "永久",
            time(b.created_at),
            <Remove
              label="解除"
              message="解除这条拉黑？"
              path={path + "/" + b.id}
              danger={false}
              after={refresh}
            />,
          ])}
        />
      )}
    </List>
  );
}

const actions: Record<string, string> = {
  approve_device: "授权控制端",
  deny_device: "拒绝控制端",
  revoke_device: "撤销设备授权",
  login: "登录",
  login_failed: "登录失败",
  logout: "退出",
  change_password: "修改密码",
  end_session: "结束会话",
  update_settings: "修改服务设置",
  create_workspace: "创建工作区",
  update_workspace: "修改工作区",
  delete_workspace: "删除工作区",
  delete_user: "删除账号",
  reset_password: "重置密码",
  add_admin: "添加管理员",
  remove_admin: "移除管理员",
  set_role: "修改角色",
  create_code: "生成 Code",
  update_code: "修改 Code",
  delete_code: "删除 Code",
  create_managed_key: "生成托管密钥",
  rotate_managed_key: "更换托管密钥",
  download_controller: "下载控制端",
  copy_code: "复制 Code",
  copy_token: "复制 Token",
  add_ssh_key: "添加 SSH 公钥",
  delete_ssh_key: "删除 SSH 公钥",
  kick: "踢出",
  unkick: "解除踢出",
  add_ban: "拉黑",
  remove_ban: "解除拉黑",
  create_token: "创建 Token",
  delete_token: "删除 Token",
};
export function AuditLog({ base }: { base: string }) {
  return (
    <List<Audit> title={base ? "审计" : "全局审计"} path={base + "audit"}>
      {(items) => (
        <Grid
          headers={["时间", "操作者", "动作", "对象", "来源"]}
          empty="还没有记录"
          rows={items.map((a) => [
            a.id,
            time(a.at),
            a.actor,
            actions[a.action] ?? a.action,
            <code>{a.target || "—"}</code>,
            <code title="代理上报的来源，仅供参考">{a.source || "—"}</code>,
          ])}
        />
      )}
    </List>
  );
}
