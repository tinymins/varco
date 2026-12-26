import type { ReactNode, SVGProps } from "react";

export type IconProps = SVGProps<SVGSVGElement>;

export function SFIcon({
  children,
  ...props
}: IconProps & { children: ReactNode }) {
  return (
    <svg
      width={18}
      height={18}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      {children}
    </svg>
  );
}

export function EyeIcon(props: IconProps) {
  return (
    <SFIcon {...props}>
      <path d="M2.5 12S6 5.75 12 5.75 21.5 12 21.5 12 18 18.25 12 18.25 2.5 12 2.5 12Z" />
      <circle cx="12" cy="12" r="2.75" />
    </SFIcon>
  );
}

export function EyeOffIcon(props: IconProps) {
  return (
    <SFIcon {...props}>
      <path d="M10.6 6A6.8 6.8 0 0 1 12 5.75C18 5.75 21.5 12 21.5 12a16.6 16.6 0 0 1-3.1 3.85" />
      <path d="M6.4 6.4A16.3 16.3 0 0 0 2.5 12s3.5 6.25 9.5 6.25c1.85 0 3.45-.55 4.8-1.35" />
      <path d="M10 10a2.8 2.8 0 0 0 4 4" />
      <path d="m3.5 3.5 17 17" />
    </SFIcon>
  );
}

export function CheckCircleIcon(props: IconProps) {
  return (
    <SFIcon {...props}>
      <circle cx="12" cy="12" r="8.75" />
      <path d="m8.75 12.25 2.25 2.25 4.5-4.75" />
    </SFIcon>
  );
}

export function AlertCircleIcon(props: IconProps) {
  return (
    <SFIcon {...props}>
      <circle cx="12" cy="12" r="8.75" />
      <path d="M12 8.25v4.25" />
      <circle cx="12" cy="15.75" r="0.85" fill="currentColor" stroke="none" />
    </SFIcon>
  );
}

export function AppearanceIcon(props: IconProps) {
  return (
    <SFIcon {...props}>
      <circle cx="12" cy="12" r="8.5" />
      <path
        d="M12 3.5a8.5 8.5 0 0 1 0 17V3.5Z"
        fill="currentColor"
        stroke="none"
      />
    </SFIcon>
  );
}
