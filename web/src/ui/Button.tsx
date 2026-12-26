import type { ButtonHTMLAttributes, ReactNode, Ref } from "react";
import { Spinner } from "./Feedback";
import { cn } from "./utils";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?:
    | "primary"
    | "default"
    | "dashed"
    | "text"
    | "link"
    | "danger"
    | "unstyled";
  size?: "xs" | "small" | "middle" | "large";
  loading?: boolean;
  block?: boolean;
  shape?: "default" | "circle" | "round";
  icon?: ReactNode;
  htmlType?: "button" | "submit" | "reset";
  danger?: boolean;
  ref?: Ref<HTMLButtonElement>;
}

function getSizeClasses(
  size: NonNullable<ButtonProps["size"]>,
  shape: NonNullable<ButtonProps["shape"]>,
  isLink: boolean,
): string {
  if (isLink) {
    if (size === "xs") return "h-auto px-1 py-0.5 text-xs rounded-[6px]";
    if (size === "small")
      return "h-auto px-1.5 py-0.5 text-[13px] rounded-[6px]";
    return "h-auto px-1.5 py-0.5 text-[14px] rounded-[6px]";
  }
  if (shape === "circle") {
    switch (size) {
      case "xs":
        return "h-[26px] w-[26px] p-0 text-xs rounded-full";
      case "small":
        return "h-[30px] w-[30px] p-0 text-[13px] rounded-full";
      case "large":
        return "h-[42px] w-[42px] p-0 text-[15px] rounded-full";
      default:
        return "h-9 w-9 p-0 text-[14px] rounded-full";
    }
  }
  const radius =
    shape === "round"
      ? "rounded-full"
      : {
          xs: "rounded-[6px]",
          small: "rounded-[7px]",
          middle: "rounded-[9px]",
          large: "rounded-[11px]",
        }[size];

  switch (size) {
    case "xs":
      return `h-[26px] px-2.5 text-xs gap-1 ${radius}`;
    case "small":
      return `h-[30px] px-3 text-[13px] gap-1.5 ${radius}`;
    case "large":
      return `h-[42px] px-5 text-[15px] gap-2 ${radius}`;
    default:
      return `h-9 px-3.5 text-[14px] gap-1.5 ${radius}`;
  }
}

function getVariantClasses(
  variant: NonNullable<ButtonProps["variant"]>,
  danger: boolean,
): string {
  if (variant === "primary") {
    if (danger) {
      return "border border-transparent bg-[var(--destructive)] text-white hover:enabled:bg-[var(--destructive-hover)]";
    }
    return "border border-transparent bg-[var(--accent)] text-[var(--accent-contrast)] hover:enabled:bg-[var(--accent-hover)]";
  }

  if (variant === "danger") {
    return "border border-transparent bg-[var(--destructive)] text-white hover:enabled:bg-[var(--destructive-hover)]";
  }

  if (variant === "dashed") {
    if (danger) {
      return "border border-dashed border-[var(--destructive)] bg-transparent text-[var(--destructive)] hover:enabled:bg-[var(--destructive-soft)]";
    }
    return "border border-dashed border-[var(--separator-strong)] bg-transparent text-[var(--label-primary)] hover:enabled:border-[var(--accent)] hover:enabled:text-[var(--accent)] hover:enabled:bg-[var(--fill-quaternary)]";
  }

  if (variant === "text") {
    if (danger) {
      return "border border-transparent bg-transparent text-[var(--destructive)] hover:enabled:bg-[var(--destructive-soft)]";
    }
    return "border border-transparent bg-transparent text-[var(--label-primary)] hover:enabled:bg-[var(--fill-quaternary)]";
  }

  if (variant === "link") {
    const color = danger ? "text-[var(--destructive)]" : "text-[var(--accent)]";
    return `border border-transparent bg-transparent ${color} font-normal hover:enabled:underline underline-offset-3`;
  }

  if (danger) {
    return "border border-[var(--destructive-soft)] bg-[var(--fill-quaternary)] text-[var(--destructive)] hover:enabled:bg-[var(--destructive-soft)]";
  }

  return "border border-[var(--separator-strong)] bg-[var(--bg-grouped-secondary)] text-[var(--label-primary)] shadow-[0_1px_2px_rgba(0,0,0,0.03)] hover:enabled:bg-[var(--fill-quaternary)]";
}

export function Button({
  variant = "default",
  size = "middle",
  loading = false,
  block = false,
  shape = "default",
  icon,
  htmlType,
  danger = false,
  disabled,
  className,
  children,
  type,
  ref,
  ...rest
}: ButtonProps) {
  const buttonType = htmlType ?? type ?? "button";
  const isDisabled = Boolean(disabled || loading);

  if (variant === "unstyled") {
    let shapeCls = "";
    if (shape === "circle") {
      shapeCls = getSizeClasses(size, "circle", false);
    } else if (shape === "round") {
      shapeCls = "rounded-full";
    }
    return (
      <button
        ref={ref}
        type={buttonType}
        disabled={isDisabled}
        className={cn(
          "inline-flex cursor-pointer select-none items-center justify-center font-medium transition-[background-color,color,border-color,box-shadow,opacity,transform] duration-150 ease-[var(--ease-apple)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-ring)] disabled:cursor-not-allowed disabled:opacity-45",
          block && "w-full",
          shapeCls,
          className,
        )}
        {...rest}
      >
        {loading ? <Spinner /> : icon}
        {children}
      </button>
    );
  }

  const sizeCls = getSizeClasses(size, shape, variant === "link");
  const variantCls = getVariantClasses(variant, danger);

  return (
    <button
      ref={ref}
      type={buttonType}
      disabled={isDisabled}
      className={cn(
        "inline-flex shrink-0 cursor-pointer select-none items-center justify-center whitespace-nowrap font-medium leading-5 transition-[background-color,color,border-color,box-shadow,opacity,transform] duration-150 ease-[var(--ease-apple)] active:enabled:scale-[0.98] focus-visible:outline-none focus-visible:shadow-[0_0_0_3px_var(--accent-ring)] disabled:cursor-not-allowed disabled:opacity-45",
        sizeCls,
        variantCls,
        block && "w-full",
        className,
      )}
      {...rest}
    >
      {loading ? <Spinner /> : icon}
      {children}
    </button>
  );
}
