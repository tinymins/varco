import { useState } from "react";
import { Dropdown } from "./Dropdown";
import { AppearanceIcon } from "./Icons";

const themes = [
  { mode: "light", label: "浅色", preview: "is-light" },
  { mode: "dark", label: "深色", preview: "is-dark" },
  { mode: "system", label: "自动", preview: "is-auto" },
] as const;
const accents = [
  { key: "blue", label: "蓝色" },
  { key: "music", label: "品红（Apple Music）" },
  { key: "purple", label: "紫色" },
  { key: "green", label: "绿色" },
  { key: "orange", label: "橙色" },
  { key: "graphite", label: "石墨色" },
] as const;

const themeKey = "varco.theme";
const accentKey = "varco.accent";
const systemDark = matchMedia("(prefers-color-scheme: dark)");

function read(key: string) {
  try {
    return localStorage.getItem(key);
  } catch {}
}
function save(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {}
}
function readTheme() {
  const value = read(themeKey);
  return value === "light" || value === "dark" ? value : "system";
}
function readAccent() {
  const key = read(accentKey);
  return accents.find((item) => item.key === key) ?? accents[0];
}
function applyTheme(theme: string) {
  document.documentElement.dataset.theme =
    theme === "system" ? (systemDark.matches ? "dark" : "light") : theme;
}
applyTheme(readTheme());
document.documentElement.dataset.accent = readAccent().key;
systemDark.addEventListener("change", () => applyTheme(readTheme()));

export function Appearance() {
  const [theme, setTheme] = useState(readTheme);
  const [accent, setAccent] = useState(readAccent);
  const [open, setOpen] = useState(false);
  return (
    <Dropdown
      open={open}
      onOpenChange={setOpen}
      placement="bottomRight"
      classNames={{ root: "appearance-popover" }}
      dropdownRender={() => (
        <div role="dialog" aria-label="外观设置">
          <div className="popover-section">
            <div className="popover-heading">外观</div>
            <fieldset className="appearance-cards" aria-label="明暗模式">
              {themes.map(({ mode, label, preview }) => (
                <button
                  key={mode}
                  type="button"
                  aria-pressed={theme === mode}
                  className={`appearance-card-btn${theme === mode ? " is-selected" : ""}`}
                  onClick={() => {
                    setTheme(mode);
                    applyTheme(mode);
                    save(themeKey, mode);
                  }}
                >
                  <span className={`mini-window ${preview}`} aria-hidden="true">
                    <span className="mini-window-bar" />
                    <span className="mini-window-body">
                      <span className="mini-window-pill" />
                    </span>
                  </span>
                  <span className="appearance-card-label">{label}</span>
                </button>
              ))}
            </fieldset>
          </div>
          <div className="popover-divider" />
          <div className="popover-section">
            <div className="popover-heading">
              <span>强调色</span>
              <span className="popover-value">{accent.label}</span>
            </div>
            <fieldset className="color-wells" aria-label="强调色选择">
              {accents.map((item) => (
                <button
                  key={item.key}
                  type="button"
                  aria-pressed={accent === item}
                  aria-label={item.label}
                  title={item.label}
                  className={`color-well well-${item.key}${accent === item ? " is-selected" : ""}`}
                  onClick={() => {
                    setAccent(item);
                    document.documentElement.dataset.accent = item.key;
                    save(accentKey, item.key);
                  }}
                />
              ))}
            </fieldset>
          </div>
        </div>
      )}
    >
      <button
        type="button"
        className={`toolbar-pill${open ? " is-open" : ""}`}
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-label="外观与强调色设置"
      >
        <AppearanceIcon className="toolbar-appearance-icon" width={16} height={16} />
        <span>外观</span>
      </button>
    </Dropdown>
  );
}
