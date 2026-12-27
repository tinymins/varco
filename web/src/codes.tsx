import { useState } from "react";
import { ChevronDown } from "lucide-react";
import {
  api,
  bytes,
  downloadPath,
  errorText,
  getCatalog,
  href,
  Load,
  prepare,
  type Client,
} from "./components";
import { Choice, CopyButton, Edit, Field, Grid, List, Remove, short, time } from "./controls";
import { Button } from "./ui/Button";
import { Dropdown } from "./ui/Dropdown";
import { AppleBanner, StatusTag } from "./ui/Feedback";
import { Modal } from "./ui/Modal";

interface Code {
  id: string;
  note: string;
  created_at: number;
  expires_at: number | null;
  max_uses: number | null;
  status: "active" | "used" | "expired";
  used_by: { hostname: string; peer: string }[];
}
interface Secret {
  ticket: string | null;
  code: string;
}
interface Copies extends Secret {
  keyed: (Secret & { name: string; fingerprint: string })[];
  managed: { fingerprint: string; assist_ticket: string; controller_available: boolean } | null;
}
interface Addresses extends Copies {
  server: string;
  ip: (Copies & { address: string }) | null;
  ip_error: string | null;
}
function Package({
  clients,
  label,
  url,
}: {
  clients: Client[];
  label: string;
  url: (file: string) => Promise<string>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function download(file: string) {
    setBusy(true);
    setError("");
    try {
      const anchor = document.createElement("a");
      anchor.href = await url(file);
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  if (!clients.length) return null;
  return (
    <>
      <Dropdown
        placement="bottomRight"
        menu={{
          items: clients.map((c) => ({
            key: c.file,
            label: c.platform + " · " + c.arch + " · " + bytes(c.size),
            onClick: () => download(c.file),
          })),
        }}
      >
        <Button size="small" loading={busy}>
          {label}
          <ChevronDown size={14} />
        </Button>
      </Dropdown>
      {error && <AppleBanner tone="error">{error}</AppleBanner>}
    </>
  );
}
function Share({ clients, secret, ssh }: { clients: Client[]; secret: Secret; ssh: boolean }) {
  const { ticket } = secret;
  if (!ticket) return <CopyButton value={secret.code} />;
  return (
    <div className="actions">
      <CopyButton
        label={ssh ? "复制被控端链接" : "复制入网链接"}
        value={href("downloads?id=" + encodeURIComponent(ticket))}
      />
      <Package
        label={ssh ? "下载被控端" : "下载入网包"}
        clients={clients}
        url={async (file) => downloadPath(file, (await prepare({ ticket })).ticket)}
      />
      {secret.code && <CopyButton value={secret.code} />}
    </div>
  );
}
function Distribution({ path, close }: { path: string; close: () => void }) {
  const [byIp, setIp] = useState(false);
  const load = () =>
    Promise.all([
      api<Addresses>(path + "/copies"),
      getCatalog()
        .then((c) => c.clients)
        .catch(() => []),
    ]);
  return (
    <Modal open title="复制 Code 与分发客户端" size="large" footer={null} onCancel={close}>
      <Load load={load}>
        {([addresses, clients], reload) => {
          const ip = byIp && !!addresses.ip;
          const shown = ip ? addresses.ip! : addresses;
          const { managed } = shown;
          return (
            <div className="stack">
              {addresses.ip && (
                <>
                  <div className="cluster">
                    <Button
                      id="address-domain"
                      size="small"
                      variant={ip ? "default" : "primary"}
                      onClick={() => setIp(false)}
                    >
                      域名 {addresses.server}
                    </Button>
                    <Button
                      id="address-ip"
                      size="small"
                      variant={ip ? "primary" : "default"}
                      onClick={() => setIp(true)}
                    >
                      IP {addresses.ip.address}
                    </Button>
                  </div>
                  <small>DNS 故障时可以发 IP 版，服务器更换 IP 后需重新分发。</small>
                </>
              )}
              {addresses.ip_error && <AppleBanner tone="warning">{addresses.ip_error}</AppleBanner>}
              <section className="secret">
                {!shown.ticket && (
                  <small>
                    {managed?.controller_available
                      ? "此 Code 的使用次数已用完，仅可下载控制端。"
                      : managed
                        ? "此 Code 已过期，无法分发。"
                        : "此 Code 已过期或次数已用完，无法分发。"}
                  </small>
                )}
                {managed?.controller_available && (
                  <div className="toolbar">
                    <strong>
                      控制端<small>设备授权后，服务端会下发 SSH 私钥。请勿发给客户。</small>
                    </strong>
                    <Package
                      clients={clients}
                      label="下载控制端"
                      url={async (file) =>
                        href("api/" + path + "/copies?controller=" + encodeURIComponent(file) + "&ip=" + ip)
                      }
                    />
                  </div>
                )}
                {shown.ticket && managed && (
                  <div className="toolbar">
                    <strong>
                      被控端<small>请将链接或程序发给客户。启动后自动获取公钥并开启 SSH。</small>
                    </strong>
                    <Share clients={clients} secret={{ ticket: managed.assist_ticket, code: "" }} ssh />
                  </div>
                )}
                {managed && (
                  <div className="toolbar">
                    <strong>
                      托管 SSH 密钥<small>{managed.fingerprint}</small>
                    </strong>
                    <Edit
                      label="更换密钥"
                      submit="更换密钥"
                      description="在线设备将自动更新，当前 SSH 连接可能中断。已分发的控制端仍可使用。"
                      action={() => api(path, "PATCH", { managed_key: "rotate" })}
                      after={reload}
                    />
                  </div>
                )}
              </section>
              <details>
                <summary className="cursor-pointer">高级选项 · 普通入网与个人公钥快速援助</summary>
                <div className="stack mt-3">
                  <section className="secret">
                    <div className="toolbar">
                      <strong>
                        普通入网<small>仅入网，不开启 SSH</small>
                      </strong>
                      <Share clients={clients} secret={shown} ssh={false} />
                    </div>
                    <code>{shown.code}</code>
                  </section>
                  {!shown.keyed.length && (
                    <small>在“我的账号设置”里添加 SSH 公钥后，可分发快速援助包与联合 Code。</small>
                  )}
                  {shown.keyed.map((k) => (
                    <section className="secret" key={k.fingerprint}>
                      <div className="toolbar">
                        <strong>
                          快速援助 · {k.name}
                          <small>{k.fingerprint}</small>
                        </strong>
                        <Share clients={clients} secret={k} ssh />
                      </div>
                      <code>{k.code}</code>
                    </section>
                  ))}
                </div>
              </details>
            </div>
          );
        }}
      </Load>
    </Modal>
  );
}
function EditCode({
  path,
  code,
  refresh,
  show,
}: {
  path: string;
  code?: Code;
  refresh: () => void;
  show: (id: string) => void;
}) {
  const [kind, setKind] = useState(
    !code
      ? "once"
      : code.expires_at
        ? code.max_uses
          ? "both"
          : "timed"
        : code.max_uses
          ? "once"
          : "permanent",
  );
  const timed = kind === "both" || kind === "timed";
  return (
    <Edit
      label={code ? "修改" : "生成 Code"}
      title={code ? "修改 Code" : "生成 Code"}
      id={code ? undefined : "code-new"}
      add={!code}
      submit={code ? "保存" : "生成"}
      after={refresh}
      action={async ({ note, duration, max }) => {
        if (code)
          await api(path + "/" + code.id, "PATCH", {
            note,
            duration: duration?.trim() ? duration : undefined,
          });
        else
          show(
            (
              await api<{ id: string }>(path, "POST", {
                note,
                duration,
                max_uses: kind === "once" ? 1 : kind === "both" ? Number(max) : undefined,
              })
            ).id,
          );
      }}
    >
      <Choice
        id="code-kind"
        label="类型"
        disabled={!!code}
        value={kind}
        onChange={(e) => setKind(e.target.value)}
      >
        <option value="once">一次性</option>
        <option value="timed">限时（到期前不限次数）</option>
        <option value="both">限时限次</option>
        <option value="permanent">永久（适合无人值守的机器）</option>
      </Choice>
      {timed && (
        <Field
          id="code-duration"
          name="duration"
          label="有效时长"
          defaultValue={code ? "" : "24h"}
          required={!code}
          placeholder="30m、24h、7d"
          hint={code && "当前至 " + time(code.expires_at) + "，留空不变，填写后从现在起算"}
        />
      )}
      {kind === "both" && (
        <Field
          id="code-max"
          name="max"
          label="最多使用次数"
          type="number"
          min="1"
          defaultValue={code?.max_uses ?? 3}
          disabled={!!code}
          required
        />
      )}
      {(kind === "once" || kind === "both") && (
        <small>被控端和普通入网每次运行各计一次，已授权的托管控制端不占次数。</small>
      )}
      <Field
        id="code-note"
        name="note"
        label="备注"
        defaultValue={code?.note}
        placeholder="发给谁、做什么用"
      />
    </Edit>
  );
}
export function Codes({ base }: { base: string }) {
  const [copy, setCopy] = useState("");
  const path = base + "codes";
  return (
    <>
      <List<Code>
        title="Code"
        path={path}
        action={(refresh) => <EditCode path={path} refresh={refresh} show={setCopy} />}
      >
        {(items, refresh) => (
          <Grid
            headers={["ID", "限制", "状态", "备注", "使用者", "创建时间", "操作"]}
            empty="还没有生成过 Code"
            rows={items.map((c) => [
              c.id,
              short(c.id),
              [c.max_uses ? "最多 " + c.max_uses + " 次" : "", c.expires_at ? "至 " + time(c.expires_at) : ""]
                .filter(Boolean)
                .join("，") || "永久",
              <StatusTag tone={c.status === "active" ? "positive" : "neutral"}>
                {{ active: "可用", used: "次数已用完", expired: "已过期" }[c.status]}
              </StatusTag>,
              c.note || "—",
              c.used_by.map((u) => u.hostname + "（" + u.peer + "）").join("，") || "—",
              time(c.created_at),
              <>
                <Button size="small" variant="text" onClick={() => setCopy(c.id)}>
                  复制
                </Button>
                <EditCode path={path} code={c} refresh={refresh} show={setCopy} />
                <Remove
                  path={path + "/" + c.id}
                  after={refresh}
                  message="删除此 Code 会立即断开对应设备，并删除相关记录。此操作无法恢复。"
                />
              </>,
            ])}
          />
        )}
      </List>
      {copy && <Distribution path={path + "/" + copy} close={() => setCopy("")} />}
    </>
  );
}
