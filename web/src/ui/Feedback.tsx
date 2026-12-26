import type { ReactNode } from "react";
import { AlertCircleIcon, CheckCircleIcon } from "./Icons";

export function Spinner({ large = false }: { large?: boolean }) {
  return (
    <div className={large ? "spinner is-lg" : "spinner"} aria-hidden="true" />
  );
}

export type BannerTone =
  | "default"
  | "busy"
  | "notice"
  | "info"
  | "warning"
  | "error";

export interface AppleBannerProps {
  tone?: BannerTone;
  icon?: ReactNode;
  className?: string;
  children: ReactNode;
}

function resolveBannerIcon(tone: BannerTone, icon?: ReactNode): ReactNode {
  if (icon !== undefined) return icon;
  switch (tone) {
    case "busy":
      return <Spinner />;
    case "notice":
      return <CheckCircleIcon width={17} height={17} />;
    case "info":
    case "warning":
    case "error":
      return <AlertCircleIcon width={17} height={17} />;
    default:
      return null;
  }
}

export function AppleBanner({
  tone = "default",
  icon,
  className,
  children,
}: AppleBannerProps) {
  const toneClass = tone === "default" ? "" : `is-${tone}`;
  const defaultIcon = resolveBannerIcon(tone, icon);

  return (
    <div
      className={["apple-banner", toneClass, className]
        .filter(Boolean)
        .join(" ")}
      role={tone === "error" ? "alert" : "status"}
    >
      {defaultIcon}
      <span>{children}</span>
    </div>
  );
}

export type StatusTagTone =
  | "neutral"
  | "positive"
  | "accent"
  | "warning"
  | "danger"
  | "destructive";

export function StatusTag({
  tone = "neutral",
  children,
}: {
  tone?: StatusTagTone;
  children: ReactNode;
}) {
  const cls = tone === "neutral" ? "status-tag" : `status-tag is-${tone}`;
  return <span className={cls}>{children}</span>;
}
