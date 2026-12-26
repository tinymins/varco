import { useEffect, useState, type ReactNode, type FormEvent } from "react";
import { Inbox, Search, Plus, Copy } from "lucide-react";
import { api, errorText, Load } from "./components";
import { Input, Password, type InputProps } from "./ui/Input";
import { Button } from "./ui/Button";
import { Modal } from "./ui/Modal";
import { AppleBanner } from "./ui/Feedback";

export const time = (s?: number | null) =>
  s ? new Date(s * 1000).toLocaleString("zh-CN", { hour12: false }) : "—";
export const short = (s?: string | null) => <code title={s ?? undefined}>{s?.slice(0, 8) || "—"}</code>;
export type Fields = Record<string, string>;

export function Field({
  label,
  hint,
  id,
  name,
  type,
  ...props
}: InputProps & { label: string; hint?: ReactNode; name: string }) {
  const Control = type === "password" ? Password : Input;
  return (
    <div className="field">
      <label htmlFor={id ?? name}>{label}</label>
      <Control {...props} {...(type === "password" ? {} : { type })} name={name} id={id ?? name} />
      {hint && <small>{hint}</small>}
    </div>
  );
}

export function Choice({
  label,
  id,
  children,
  ...props
}: React.SelectHTMLAttributes<HTMLSelectElement> & { label: string; id: string }) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select {...props} id={id}>
        {children}
      </select>
    </div>
  );
}

interface FormProps {
  id?: string;
  submit?: string;
  action: (fields: Fields) => Promise<unknown>;
  children?: ReactNode;
  danger?: boolean;
  cancel?: () => void;
  disabled?: boolean;
  after?: () => void;
}

export function Form({ id, submit = "保存", action, children, danger, cancel, disabled, after }: FormProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function send(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy || disabled) return;
    const fields = Object.fromEntries(new FormData(e.currentTarget)) as Fields;
    setBusy(true);
    setError("");
    try {
      await action(fields);
      after?.();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form id={id} onSubmit={send} className="stack">
      {children}
      {error && <AppleBanner tone="error">{error}</AppleBanner>}
      <div className="actions">
        {cancel && (
          <Button disabled={busy} onClick={cancel}>
            取消
          </Button>
        )}
        <Button type="submit" variant="primary" danger={danger} disabled={disabled} loading={busy}>
          {submit}
        </Button>
      </div>
    </form>
  );
}

interface EditProps extends FormProps {
  label: string;
  title?: string;
  add?: boolean;
  description?: ReactNode;
}
export function Edit({ label, title = label, add, id, description, after, ...props }: EditProps) {
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const close = () => setOpen(false);
  return (
    <>
      <Button
        id={id}
        icon={add ? <Plus size={16} /> : null}
        size={add ? "middle" : "small"}
        danger={props.danger}
        variant={add ? "primary" : "text"}
        onClick={() => setOpen(true)}
      >
        {label}
      </Button>
      {open && (
        <Modal open title={title} onCancel={close} footer={null} confirmLoading={saving}>
          <Form
            {...props}
            action={async (fields) => {
              setSaving(true);
              try {
                return await props.action(fields);
              } finally {
                setSaving(false);
              }
            }}
            cancel={close}
            after={() => {
              close();
              after?.();
            }}
          >
            {description && <p className="muted">{description}</p>}
            {props.children}
          </Form>
        </Modal>
      )}
    </>
  );
}
export function Remove({
  path,
  after,
  label = "删除",
  message,
  method = "DELETE",
  body,
  danger = true,
}: {
  path: string;
  after: () => void;
  label?: string;
  message: string;
  method?: string;
  body?: unknown;
  danger?: boolean;
}) {
  return (
    <Edit
      label={label}
      title={"确认" + label}
      description={message}
      danger={danger}
      action={() => api(path, method, body)}
      submit={label}
      after={after}
    />
  );
}

export function Panel({
  title,
  hint,
  action,
  children,
}: {
  title: string;
  hint?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      <div className="toolbar">
        <h2>{title}</h2>
        {action}
      </div>
      {children}
      {hint && <p className="hint">{hint}</p>}
    </section>
  );
}
export function Grid({ headers, rows, empty }: { headers: string[]; rows: ReactNode[][]; empty: string }) {
  if (!rows.length)
    return (
      <div className="empty">
        <Inbox size={29} strokeWidth={1.4} />
        <span>{empty}</span>
      </div>
    );
  return (
    <div className="scroll-table">
      <table>
        <thead>
          <tr>
            {headers.map((h) => (
              <th key={h}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(([key, ...cells]) => (
            <tr key={String(key)}>
              {cells.map((cell, i) => (
                <td key={headers[i]} className={headers[i] === "操作" ? "operations" : undefined}>
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const limit = 50;
interface Page<T> {
  items: T[];
  total: number;
}
export function List<T>({
  title,
  path,
  action,
  children,
}: {
  title: string;
  path: string;
  action?: (reload: () => void) => ReactNode;
  children: (items: T[], reload: () => void) => ReactNode;
}) {
  const params = new URLSearchParams(location.search);
  const [query, setQuery] = useState(params.get("q") ?? "");
  const [state, setState] = useState({
    q: query,
    offset: Math.max(0, parseInt(params.get("offset") ?? "0") || 0),
  });
  const { q, offset } = state;
  useEffect(() => {
    if (query === q) return;
    const timer = setTimeout(() => setState({ q: query, offset: 0 }), 250);
    return () => clearTimeout(timer);
  }, [query, q]);
  const search = new URLSearchParams();
  if (q) search.set("q", q);
  if (offset) search.set("offset", String(offset));
  const key = search.toString();
  useEffect(() => {
    history.replaceState(null, "", location.pathname + (key ? "?" + key : ""));
  }, [key]);
  search.set("limit", String(limit));
  const move = (offset: number) => setState({ q, offset });
  const [version, reload] = useState(0);
  const refresh = () => reload((v) => v + 1);
  return (
    <Panel title={title} action={action?.(refresh)}>
      <Input
        type="search"
        aria-label="搜索"
        placeholder="搜索"
        prefix={<Search size={16} />}
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        className="w-full sm:w-72"
      />
      <Load key={key + "/" + version} load={() => api<Page<T>>(path + "?" + search)}>
        {({ items, total }) => (
          <>
            {children(items, refresh)}
            {(offset > 0 || total > limit) && (
              <div className="actions">
                <Button size="small" disabled={!offset} onClick={() => move(Math.max(0, offset - limit))}>
                  上一页
                </Button>
                <span className="muted">
                  {Math.min(total, offset + 1)}–{Math.min(offset + limit, total)} / {total}
                </span>
                <Button size="small" disabled={offset + limit >= total} onClick={() => move(offset + limit)}>
                  下一页
                </Button>
              </div>
            )}
          </>
        )}
      </Load>
    </Panel>
  );
}

export function CopyButton({
  label = "复制",
  value,
}: {
  label?: string;
  value: string | (() => Promise<string>);
}) {
  const [feedback, setFeedback] = useState("");
  useEffect(() => {
    if (feedback) {
      const t = setTimeout(() => setFeedback(""), 2200);
      return () => clearTimeout(t);
    }
  }, [feedback]);
  return (
    <Button
      size="small"
      icon={<Copy size={14} />}
      onClick={async (e) => {
        const parent = e.currentTarget.closest("dialog") ?? document.body;
        try {
          const text = typeof value === "string" ? value : await value();
          try {
            await navigator.clipboard.writeText(text);
          } catch {
            const field = document.createElement("textarea");
            field.value = text;
            parent.append(field);
            field.select();
            try {
              if (!document.execCommand("copy")) throw new Error("复制失败");
            } finally {
              field.remove();
            }
          }
          setFeedback("已复制");
        } catch (e) {
          setFeedback(errorText(e));
        }
      }}
    >
      {feedback || label}
    </Button>
  );
}
