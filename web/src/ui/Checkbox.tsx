import {
  type ChangeEvent,
  type InputHTMLAttributes,
  type ReactNode,
  type Ref,
  useEffect,
  useRef,
  useState,
} from "react";
import { cn } from "./utils";

export interface CheckboxProps
  extends Omit<
    InputHTMLAttributes<HTMLInputElement>,
    "type" | "onChange" | "value"
  > {
  checked?: boolean;
  onChange?: (e: ChangeEvent<HTMLInputElement>) => void;
  children?: ReactNode;
  indeterminate?: boolean;
  value?: boolean;
  ref?: Ref<HTMLInputElement>;
}

export interface CheckboxGroupOption {
  label: ReactNode;
  value: string | number;
  disabled?: boolean;
}

export interface CheckboxGroupProps {
  options?: CheckboxGroupOption[];
  value?: (string | number)[];
  defaultValue?: (string | number)[];
  onChange?: (values: (string | number)[]) => void;
  disabled?: boolean;
  className?: string;
}

export function Checkbox({
  checked,
  defaultChecked,
  value,
  onChange,
  children,
  indeterminate = false,
  disabled,
  className,
  ref,
  ...rest
}: CheckboxProps) {
  const innerRef = useRef<HTMLInputElement | null>(null);
  const resolvedChecked = checked ?? value;

  useEffect(() => {
    if (innerRef.current) {
      innerRef.current.indeterminate = indeterminate;
    }
  }, [indeterminate]);

  const setRefs = (node: HTMLInputElement | null) => {
    innerRef.current = node;
    if (typeof ref === "function") {
      ref(node);
    } else if (ref && "current" in ref) {
      ref.current = node;
    }
  };

  return (
    <label
      className={cn(
        "inline-flex select-none items-center gap-2 text-[14px] leading-5 text-[var(--label-primary)]",
        disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer",
        className,
      )}
    >
      <span className="relative inline-flex size-4 shrink-0 items-center justify-center">
        <input
          ref={setRefs}
          type="checkbox"
          checked={resolvedChecked}
          defaultChecked={defaultChecked}
          disabled={disabled}
          onChange={onChange}
          className="peer sr-only"
          {...rest}
        />
        <span
          aria-hidden="true"
          className={cn(
            "grid size-4 place-items-center rounded-[5px] border border-[var(--separator-strong)] bg-[var(--bg-grouped-secondary)] text-transparent transition-[background-color,border-color,box-shadow,color] duration-140 ease-[var(--ease-apple)]",
            "peer-checked:border-[var(--accent)] peer-checked:bg-[var(--accent)] peer-checked:text-[var(--accent-contrast)]",
            "peer-focus-visible:shadow-[0_0_0_3px_var(--accent-ring)]",
            indeterminate &&
              "border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-contrast)]",
          )}
        >
          {indeterminate ? (
            <svg width="10" height="10" viewBox="0 0 12 12" fill="none">
              <path
                d="M2.5 6H9.5"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
              />
            </svg>
          ) : (
            <svg width="10" height="10" viewBox="0 0 12 12" fill="none">
              <path
                d="M2.25 6.25L4.75 8.75L9.75 3.25"
                stroke="currentColor"
                strokeWidth="1.9"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          )}
        </span>
      </span>
      {children !== undefined && children !== null ? (
        <span className="min-w-0">{children}</span>
      ) : null}
    </label>
  );
}

export function CheckboxGroup({
  options = [],
  value,
  defaultValue = [],
  onChange,
  disabled,
  className,
}: CheckboxGroupProps) {
  const [internal, setInternal] = useState<(string | number)[]>(defaultValue);
  const current = value ?? internal;

  const toggle = (itemVal: string | number, nextChecked: boolean) => {
    const next = nextChecked
      ? [...current, itemVal]
      : current.filter((v) => v !== itemVal);
    if (value === undefined) setInternal(next);
    onChange?.(next);
  };

  return (
    <div className={cn("flex flex-wrap items-center gap-3", className)}>
      {options.map((opt) => (
        <Checkbox
          key={String(opt.value)}
          checked={current.includes(opt.value)}
          disabled={disabled || opt.disabled}
          onChange={(e) => toggle(opt.value, e.target.checked)}
        >
          {opt.label}
        </Checkbox>
      ))}
    </div>
  );
}
