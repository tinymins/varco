import type { CSSProperties, ReactNode } from "react";
import { cn } from "./utils";

export interface SegmentedControlOption<
  T extends string | number | boolean = string,
> {
  label: ReactNode;
  value: T;
}

export interface SegmentedControlProps<
  T extends string | number | boolean = string,
> {
  value?: T;
  onChange?: (value: T) => void;
  options: SegmentedControlOption<T>[];
  disabled?: boolean;
  className?: string;
}

export function SegmentedControl<T extends string | number | boolean = string>({
  value,
  onChange,
  options,
  disabled = false,
  className,
}: SegmentedControlProps<T>) {
  const foundIndex = options.findIndex((opt) => opt.value === value);
  const activeIndex = Math.max(0, foundIndex);
  const style = {
    "--seg-count": Math.max(1, options.length),
    "--seg-index": activeIndex,
  } as CSSProperties;

  return (
    <div
      role="radiogroup"
      style={style}
      className={cn(
        "sheet-segmented is-inline items-center",
        disabled && "opacity-50",
        className,
      )}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={String(opt.value)}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={disabled}
            onClick={() => {
              if (!disabled && opt.value !== value) {
                onChange?.(opt.value);
              }
            }}
            className={cn(
              "sheet-seg-btn inline-flex items-center justify-center gap-1.5 px-3 whitespace-nowrap",
              active && "is-active",
            )}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
