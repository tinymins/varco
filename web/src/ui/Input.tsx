import { Search, X } from "lucide-react";
import {
  type ChangeEvent,
  type InputHTMLAttributes,
  type KeyboardEvent,
  type ReactNode,
  type Ref,
  type TextareaHTMLAttributes,
  useState,
} from "react";
import { EyeIcon, EyeOffIcon } from "./Icons";
import { cn } from "./utils";

export interface InputProps
  extends Omit<
    InputHTMLAttributes<HTMLInputElement>,
    "size" | "prefix" | "suffix"
  > {
  size?: "small" | "middle" | "large";
  prefix?: ReactNode;
  suffix?: ReactNode;
  status?: "error" | "warning";
  allowClear?: boolean;
  onPressEnter?: (e: KeyboardEvent<HTMLInputElement>) => void;
  ref?: Ref<HTMLInputElement>;
}

export interface PasswordProps extends Omit<InputProps, "type" | "suffix"> {
  visibilityToggle?:
    | boolean
    | { visible?: boolean; onVisibleChange?: (visible: boolean) => void };
  iconRender?: (visible: boolean) => ReactNode;
}

export interface SearchInputProps extends Omit<InputProps, "suffix"> {
  onSearch?: (value: string) => void;
}

export interface TextAreaProps
  extends Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, "size"> {
  size?: "small" | "middle" | "large";
  status?: "error" | "warning";
  ref?: Ref<HTMLTextAreaElement>;
}

function getStatusClasses(
  status?: "error" | "warning",
  within = false,
): string {
  if (status === "error") {
    return within
      ? "border-[var(--destructive)] focus-within:border-[var(--destructive)] focus-within:shadow-[0_0_0_3px_var(--destructive-soft)]"
      : "border-[var(--destructive)] focus:border-[var(--destructive)] focus:shadow-[0_0_0_3px_var(--destructive-soft)]";
  }
  if (status === "warning") {
    return within
      ? "border-[var(--warning)] focus-within:border-[var(--warning)] focus-within:shadow-[0_0_0_3px_var(--warning-soft)]"
      : "border-[var(--warning)] focus:border-[var(--warning)] focus:shadow-[0_0_0_3px_var(--warning-soft)]";
  }
  return within
    ? "border-[var(--separator-strong)] focus-within:border-[var(--accent)] focus-within:shadow-[0_0_0_3px_var(--accent-ring)]"
    : "border-[var(--separator-strong)] focus:border-[var(--accent)] focus:shadow-[0_0_0_3px_var(--accent-ring)]";
}

function getSizeClasses(size: "small" | "middle" | "large"): string {
  switch (size) {
    case "small":
      return "h-[30px] px-2.5 text-[13px]";
    case "large":
      return "h-[42px] px-3.5 text-[15px]";
    default:
      return "h-9 px-3 text-[14px]";
  }
}

const EXPLICIT_WIDTH_RE = /(?:^|\s|!)(?:w-|flex-1\b|flex-\[)/;

export function Input({
  size = "middle",
  prefix,
  suffix,
  status,
  allowClear = false,
  onPressEnter,
  onKeyDown,
  onChange,
  value,
  disabled,
  className,
  style,
  ref,
  ...rest
}: InputProps) {
  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" && !e.nativeEvent.isComposing) {
      onPressEnter?.(e);
    }
    onKeyDown?.(e);
  };

  const hasCustomWidth = Boolean(
    className && EXPLICIT_WIDTH_RE.test(className),
  );
  const hasDecorators = Boolean(prefix || suffix || allowClear);

  if (!hasDecorators) {
    return (
      <input
        ref={ref}
        value={value}
        disabled={disabled}
        style={style}
        aria-invalid={status === "error" || rest["aria-invalid"]}
        onChange={onChange}
        onKeyDown={handleKeyDown}
        className={cn(
          !hasCustomWidth && "w-full",
          "min-w-0 rounded-[9px] border bg-[var(--bg-grouped-secondary)] text-[var(--label-primary)] leading-5 outline-none transition-[border-color,box-shadow,background-color] duration-150 ease-[var(--ease-apple)] placeholder:text-[var(--label-tertiary)] disabled:cursor-not-allowed disabled:bg-[var(--fill-quaternary)] disabled:opacity-55 read-only:bg-[var(--fill-quaternary)]",
          getSizeClasses(size),
          getStatusClasses(status, false),
          className,
        )}
        {...rest}
      />
    );
  }

  const showClear =
    allowClear && !disabled && value !== undefined && String(value).length > 0;

  const handleClear = () => {
    if (!onChange) return;
    const synthetic = {
      target: { value: "" },
      currentTarget: { value: "" },
    } as ChangeEvent<HTMLInputElement>;
    onChange(synthetic);
  };

  return (
    <div
      style={style}
      className={cn(
        "flex min-w-0 items-center gap-2 rounded-[9px] border bg-[var(--bg-grouped-secondary)] text-[var(--label-primary)] transition-[border-color,box-shadow,background-color] duration-150 ease-[var(--ease-apple)]",
        !hasCustomWidth && "w-full",
        getSizeClasses(size),
        getStatusClasses(status, true),
        disabled && "cursor-not-allowed bg-[var(--fill-quaternary)] opacity-55",
        className,
      )}
    >
      {prefix ? (
        <span className="flex shrink-0 items-center text-[var(--label-tertiary)]">
          {prefix}
        </span>
      ) : null}
      <input
        ref={ref}
        value={value}
        disabled={disabled}
        aria-invalid={status === "error" || rest["aria-invalid"]}
        onChange={onChange}
        onKeyDown={handleKeyDown}
        className={cn(
          "h-full min-w-0 flex-1 border-0 bg-transparent p-0 font-inherit text-inherit outline-none placeholder:text-[var(--label-tertiary)] disabled:cursor-not-allowed",
          allowClear && "[&::-webkit-search-cancel-button]:hidden",
        )}
        {...rest}
      />
      {showClear ? (
        <button
          type="button"
          tabIndex={-1}
          aria-label="清除"
          onClick={handleClear}
          className="grid size-5 shrink-0 cursor-pointer place-items-center rounded-full border-0 bg-transparent p-0 text-[var(--label-tertiary)] transition-colors duration-120 hover:bg-[var(--fill-tertiary)] hover:text-[var(--label-primary)]"
        >
          <X size={13} strokeWidth={1.75} />
        </button>
      ) : null}
      {suffix ? (
        <span className="flex shrink-0 items-center text-[var(--label-tertiary)]">
          {suffix}
        </span>
      ) : null}
    </div>
  );
}

export function Password({
  visibilityToggle = true,
  iconRender,
  disabled,
  ref,
  ...rest
}: PasswordProps) {
  const [internalVisible, setInternalVisible] = useState(false);
  const toggleCfg =
    typeof visibilityToggle === "object" ? visibilityToggle : undefined;
  const visible = toggleCfg?.visible ?? internalVisible;

  const toggle = () => {
    const next = !visible;
    if (toggleCfg?.visible === undefined) {
      setInternalVisible(next);
    }
    toggleCfg?.onVisibleChange?.(next);
  };

  let defaultToggleIcon: ReactNode = <EyeIcon width={16} height={16} />;
  if (visible) {
    defaultToggleIcon = <EyeOffIcon width={16} height={16} />;
  }

  const toggleNode =
    visibilityToggle === false ? undefined : (
      <button
        type="button"
        disabled={disabled}
        aria-label={visible ? "隐藏密码" : "显示密码"}
        onClick={toggle}
        className="grid size-6 cursor-pointer place-items-center rounded-md border-0 bg-transparent p-0 text-[var(--label-tertiary)] transition-colors duration-120 hover:enabled:bg-[var(--fill-quaternary)] hover:enabled:text-[var(--label-primary)] disabled:cursor-not-allowed"
      >
        {iconRender ? iconRender(visible) : defaultToggleIcon}
      </button>
    );

  return (
    <Input
      ref={ref}
      type={visible ? "text" : "password"}
      disabled={disabled}
      suffix={toggleNode}
      {...rest}
    />
  );
}

export function SearchInput({
  onSearch,
  onPressEnter,
  prefix,
  ref,
  ...rest
}: SearchInputProps) {
  return (
    <Input
      ref={ref}
      type="search"
      prefix={
        prefix ?? <Search size={15} strokeWidth={1.75} aria-hidden="true" />
      }
      onPressEnter={(e) => {
        onPressEnter?.(e);
        onSearch?.(e.currentTarget.value);
      }}
      {...rest}
    />
  );
}

export function TextArea({
  size = "middle",
  status,
  className,
  rows = 3,
  ref,
  ...rest
}: TextAreaProps) {
  let sizeCls = "px-3 py-2 text-[14px]";
  if (size === "small") {
    sizeCls = "px-2.5 py-1.5 text-[13px]";
  } else if (size === "large") {
    sizeCls = "px-3.5 py-2.5 text-[15px]";
  }

  return (
    <textarea
      ref={ref}
      rows={rows}
      aria-invalid={status === "error" || rest["aria-invalid"]}
      className={cn(
        "w-full min-w-0 rounded-[9px] border bg-[var(--bg-grouped-secondary)] text-[var(--label-primary)] leading-5 outline-none transition-[border-color,box-shadow,background-color] duration-150 ease-[var(--ease-apple)] placeholder:text-[var(--label-tertiary)] disabled:cursor-not-allowed disabled:bg-[var(--fill-quaternary)] disabled:opacity-55 read-only:bg-[var(--fill-quaternary)]",
        sizeCls,
        getStatusClasses(status, false),
        className,
      )}
      {...rest}
    />
  );
}
