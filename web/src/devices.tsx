import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { api, errorText, href, Load } from "./components";
import { Field, Grid, Panel, Remove, short, time } from "./controls";
import { Button } from "./ui/Button";
import { AppleBanner } from "./ui/Feedback";
import { SegmentedControl } from "./ui/SegmentedControl";

interface Device {
  id: string;
  hostname: string;
  platform: string;
  device_id: string;
  controller_ip: string;
  code_id: string;
}
interface Grant extends Device {
  days: number;
  granted_at: number;
  expires_at: number | null;
  approver: string;
}
interface Request extends Device {
  requested_at: number;
  expires_at: number;
  can_remember: boolean;
  status: "pending" | "approved" | "denied" | "expired";
}
const result = {
  approved: "设备已授权，请返回控制端。",
  denied: "已拒绝此请求。",
  expired: "请求已过期，请在控制端重新发起。",
};

function Confirmation({ request, path, returnTo }: { request: Request; path: string; returnTo: string }) {
  const [status, setStatus] = useState(request.status);
  const [days, setDays] = useState(0);
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (status !== "pending") return;
    const timer = setTimeout(() => setStatus("expired"), Math.max(0, request.expires_at * 1000 - Date.now()));
    return () => clearTimeout(timer);
  }, [status, request.expires_at]);
  async function decide(approve: boolean) {
    if (busy) return;
    setError("");
    setBusy(true);
    try {
      await api(path, "POST", { approve, days: approve ? days : 0, confirmation_code: approve ? code : "" });
      setStatus(approve ? "approved" : "denied");
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel decision">
      <ShieldCheck size={32} strokeWidth={1.6} />
      <h2>控制端授权</h2>
      {status !== "pending" ? (
        <>
          <AppleBanner tone={status === "approved" ? "notice" : "warning"}>{result[status]}</AppleBanner>
          <a data-route className="quiet-link" href={href(returnTo)}>
            查看授权设备 →
          </a>
        </>
      ) : (
        <>
          <p className="muted">授权后，这台设备可以获取托管 SSH 私钥。请确认是你发起的请求。</p>
          <dl>
            <dt>主机名</dt>
            <dd>{request.hostname}</dd>
            <dt>系统</dt>
            <dd>{request.platform}</dd>
            <dt>来源 IP</dt>
            <dd>{request.controller_ip}</dd>
            <dt>设备 ID</dt>
            <dd>
              <code>{request.device_id}</code>
            </dd>
            <dt>Code</dt>
            <dd>{short(request.code_id)}</dd>
            <dt>请求时间</dt>
            <dd>{time(request.requested_at)}</dd>
            <dt>有效至</dt>
            <dd>{time(request.expires_at)}</dd>
          </dl>
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              void decide(true);
            }}
          >
            <Field
              name="confirmation_code"
              label="控制端显示的 6 位确认码"
              autoComplete="off"
              inputMode="numeric"
              pattern="[0-9]{6}"
              required
              maxLength={6}
              placeholder="输入确认码"
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
            />
            {request.can_remember ? (
              <SegmentedControl
                value={days}
                onChange={setDays}
                options={[
                  { value: 0, label: "仅本次" },
                  { value: 7, label: "记住 7 天" },
                  { value: 30, label: "记住 30 天" },
                ]}
              />
            ) : (
              <p className="muted">此设备只支持单次授权。</p>
            )}
            {error && <AppleBanner tone="error">{error}</AppleBanner>}
            <div className="actions">
              <Button danger disabled={busy} onClick={() => decide(false)}>
                拒绝
              </Button>
              <Button variant="primary" disabled={code.length !== 6} loading={busy} type="submit">
                确认授权
              </Button>
            </div>
          </form>
        </>
      )}
    </section>
  );
}

export function Devices({ base }: { base: string }) {
  const id = new URLSearchParams(location.search).get("request");
  const path = base + "devices";
  if (id) {
    const url = base + "requests/" + encodeURIComponent(id);
    return (
      <Load load={() => api<Request>(url)}>
        {(request) => <Confirmation request={request} path={url} returnTo={path} />}
      </Load>
    );
  }
  return (
    <Load load={() => api<Grant[]>(path)}>
      {(items, refresh) => (
        <Panel
          title="已授权的控制端"
          hint="从控制端打开授权链接，登录后输入确认码。撤销授权会立即断开对应连接。"
          action={
            <Button size="small" onClick={refresh}>
              刷新
            </Button>
          }
        >
          <Grid
            headers={["主机名", "设备 ID", "Code", "来源 IP", "授权人", "授权时间", "有效期", "操作"]}
            empty="暂无已授权的控制端"
            rows={items.map((d) => [
              d.id,
              <>
                {d.hostname}
                <small>{d.platform}</small>
              </>,
              short(d.device_id),
              short(d.code_id),
              d.controller_ip,
              d.approver,
              time(d.granted_at),
              d.days ? (
                <>
                  {d.days} 天<small>{time(d.expires_at)} 到期</small>
                </>
              ) : (
                "仅本次"
              ),
              <Remove
                path={path + "/" + d.id}
                after={refresh}
                label="撤销"
                message={"撤销 " + d.hostname + " 的授权并断开当前连接？下次连接需要重新授权。"}
              />,
            ])}
          />
        </Panel>
      )}
    </Load>
  );
}
