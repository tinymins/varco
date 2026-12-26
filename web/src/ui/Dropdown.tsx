import {
  cloneElement,
  Fragment,
  isValidElement,
  type ReactElement,
  type ReactNode,
  type Ref,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import { usePresenceTransition } from "./motion";
import {
  cn,
  type Placement,
  portalFloating,
  useTopLayerPosition,
} from "./utils";

export interface DropdownMenuItem {
  key?: string;
  label?: ReactNode;
  icon?: ReactNode;
  disabled?: boolean;
  danger?: boolean;
  type?: "divider" | "group" | "label";
  children?: DropdownMenuItem[];
  onClick?: () => void;
}

export interface DropdownMenuConfig {
  items: DropdownMenuItem[];
  onClick?: (info: { key: string }) => void;
}

export interface DropdownProps {
  menu?: DropdownMenuConfig;
  trigger?: Array<"click" | "hover" | "contextMenu">;
  placement?: Placement;
  children: ReactElement;
  dropdownRender?: (menu: ReactNode) => ReactNode;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  disabled?: boolean;
  arrow?: boolean;
  classNames?: { root?: string };
}

function assignRef<T>(ref: Ref<T> | undefined, value: T | null): void {
  if (!ref) return;
  if (typeof ref === "function") {
    ref(value);
  } else if (typeof ref === "object" && "current" in ref) {
    ref.current = value;
  }
}

export function Dropdown({
  menu,
  trigger = ["click"],
  placement = "bottomLeft",
  children,
  dropdownRender,
  open: openProp,
  onOpenChange,
  disabled = false,
  classNames,
}: DropdownProps) {
  const anchorRef = useRef<HTMLElement | null>(null);
  const floatingRef = useRef<HTMLDivElement | null>(null);
  const hoverTimer = useRef<number | null>(null);
  const [internalOpen, setInternalOpen] = useState(false);

  const isOpen = !disabled && (openProp ?? internalOpen);

  const setOpen = useCallback(
    (next: boolean) => {
      if (disabled && next) return;
      if (openProp === undefined) setInternalOpen(next);
      onOpenChange?.(next);
    },
    [disabled, openProp, onOpenChange],
  );

  const { mounted, state, closing, finishClose } = usePresenceTransition(
    isOpen,
    150,
  );

  useTopLayerPosition({
    active: mounted,
    anchorRef,
    floatingRef,
    placement,
    gap: 6,
    fitViewport: true,
    onOutOfView: () => setOpen(false),
  });

  useEffect(() => {
    if (!isOpen) return;
    function onPointerDown(e: PointerEvent) {
      const target = e.target;
      if (!(target instanceof Node)) return;
      if (anchorRef.current?.contains(target)) return;
      if (floatingRef.current?.contains(target)) return;
      setOpen(false);
    }
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setOpen(false);
      }
    }
    document.addEventListener("pointerdown", onPointerDown, true);
    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown, true);
      document.removeEventListener("keydown", onKeyDown, true);
    };
  }, [isOpen, setOpen]);

  useEffect(() => {
    return () => {
      if (hoverTimer.current !== null) window.clearTimeout(hoverTimer.current);
    };
  }, []);

  if (!isValidElement(children)) return children;

  const childProps = (children.props ?? {}) as Record<string, unknown>;
  const childRef =
    (childProps.ref as Ref<HTMLElement> | undefined) ??
    (children as unknown as { ref?: Ref<HTMLElement> }).ref;

  const usesClick = trigger.includes("click");
  const usesHover = trigger.includes("hover");
  const usesContext = trigger.includes("contextMenu");

  const handleHoverEnter = () => {
    if (!usesHover || disabled) return;
    if (hoverTimer.current !== null) window.clearTimeout(hoverTimer.current);
    setOpen(true);
  };

  const handleHoverLeave = () => {
    if (!usesHover) return;
    if (hoverTimer.current !== null) window.clearTimeout(hoverTimer.current);
    hoverTimer.current = window.setTimeout(() => setOpen(false), 120);
  };

  const renderItem = (item: DropdownMenuItem, idx: number): ReactNode => {
    const key = item.key ?? `item-${idx}`;
    if (item.type === "divider") {
      return (
        <div
          key={key}
          role="separator"
          className="my-1 h-px bg-[var(--separator)]"
        />
      );
    }
    if (item.type === "label" || item.type === "group") {
      return (
        <Fragment key={key}>
          {item.label ? (
            <div className="px-2.5 py-1.5 text-xs leading-4 text-[var(--label-secondary)]">
              {item.label}
            </div>
          ) : null}
          {item.children?.map((sub, subIdx) => renderItem(sub, subIdx))}
        </Fragment>
      );
    }
    return (
      <button
        key={key}
        type="button"
        role="menuitem"
        disabled={item.disabled}
        onClick={() => {
          if (item.disabled) return;
          item.onClick?.();
          if (item.key !== undefined) {
            menu?.onClick?.({ key: item.key });
          }
          setOpen(false);
        }}
        className={cn(
          "flex min-h-8 w-full cursor-pointer items-center gap-2 rounded-[7px] border-0 bg-transparent px-2.5 py-1.5 text-left text-[13px] leading-[18px] transition-colors duration-120",
          item.danger
            ? "text-[var(--destructive)] hover:enabled:bg-[var(--destructive-soft)]"
            : "text-[var(--label-primary)] hover:enabled:bg-[var(--fill-quaternary)]",
          "disabled:cursor-not-allowed disabled:opacity-40",
        )}
      >
        {item.icon ? (
          <span className="flex shrink-0 items-center text-[var(--label-secondary)]">
            {item.icon}
          </span>
        ) : null}
        <span className="min-w-0 flex-1">{item.label}</span>
      </button>
    );
  };

  const menuList = (
    <div role="menu" className="min-w-36 p-1">
      {(menu?.items ?? []).map((item, idx) => renderItem(item, idx))}
    </div>
  );

  const cloned = cloneElement(
    children as ReactElement<Record<string, unknown>>,
    {
      ref: (node: HTMLElement | null) => {
        anchorRef.current = node;
        assignRef(childRef, node);
      },
      onClick: (e: React.MouseEvent<HTMLElement>) => {
        (
          childProps.onClick as
            | ((ev: React.MouseEvent<HTMLElement>) => void)
            | undefined
        )?.(e);
        if (!e.defaultPrevented && usesClick && !disabled) {
          setOpen(!isOpen);
        }
      },
      onContextMenu: (e: React.MouseEvent<HTMLElement>) => {
        (
          childProps.onContextMenu as
            | ((ev: React.MouseEvent<HTMLElement>) => void)
            | undefined
        )?.(e);
        if (!e.defaultPrevented && usesContext && !disabled) {
          e.preventDefault();
          setOpen(true);
        }
      },
      onMouseEnter: (e: React.MouseEvent<HTMLElement>) => {
        handleHoverEnter();
        (
          childProps.onMouseEnter as
            | ((ev: React.MouseEvent<HTMLElement>) => void)
            | undefined
        )?.(e);
      },
      onMouseLeave: (e: React.MouseEvent<HTMLElement>) => {
        handleHoverLeave();
        (
          childProps.onMouseLeave as
            | ((ev: React.MouseEvent<HTMLElement>) => void)
            | undefined
        )?.(e);
      },
    },
  );

  return (
    <>
      {cloned}
      {mounted &&
        portalFloating(
          <div
            ref={floatingRef}
            popover="manual"
            data-state={state}
            inert={closing || undefined}
            onMouseEnter={handleHoverEnter}
            onMouseLeave={handleHoverLeave}
            onAnimationEnd={(e) => {
              if (e.target === e.currentTarget && closing) finishClose();
            }}
            className={cn("ui-top-popover", classNames?.root)}
          >
            {dropdownRender ? dropdownRender(menuList) : menuList}
          </div>,
          anchorRef.current,
        )}
    </>
  );
}
