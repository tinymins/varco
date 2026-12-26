import { X } from "lucide-react";
import { type CSSProperties, type ReactNode, useRef, useState } from "react";
import { Button } from "./Button";
import { useDialogTransition } from "./motion";
import { cn, portalModal } from "./utils";

export type ScaledModalSize =
  | "full"
  | "almost-full"
  | "large"
  | "default"
  | "inset"
  | "form";

export interface ModalProps {
  open?: boolean;
  title?: ReactNode;
  okText?: string;
  cancelText?: string;
  okButtonProps?: {
    danger?: boolean;
    loading?: boolean;
    disabled?: boolean;
  };
  cancelButtonProps?: {
    disabled?: boolean;
  };
  // biome-ignore lint/suspicious/noConfusingVoidType: callers may return void or Promise
  onOk?: () => void | Promise<unknown>;
  onCancel?: () => void;
  footer?: ReactNode | null;
  width?: number | string;
  size?: ScaledModalSize;
  maskClosable?: boolean;
  keyboard?: boolean;
  closable?: boolean;
  destroyOnClose?: boolean;
  destroyOnHidden?: boolean;
  confirmLoading?: boolean;
  zIndex?: number;
  bodyStyle?: CSSProperties;
  styles?: { body?: CSSProperties; root?: CSSProperties; mask?: CSSProperties };
  style?: CSSProperties;
  className?: string;
  wrapClassName?: string;
  children?: ReactNode;
  extra?: ReactNode;
  centered?: boolean;
  afterOpenChange?: (open: boolean) => void;
  container?: HTMLElement | null;
}

function resolveModalWidth(
  width?: number | string,
  size?: ScaledModalSize,
): string {
  if (width !== undefined) {
    return typeof width === "number" ? `${width}px` : width;
  }
  switch (size) {
    case "full":
      return "calc(100vw - 24px)";
    case "almost-full":
      return "min(1120px, calc(100vw - 32px))";
    case "large":
      return "min(760px, calc(100vw - 24px))";
    case "form":
      return "min(540px, calc(100vw - 24px))";
    default:
      return "min(480px, calc(100vw - 24px))";
  }
}

export function Modal({
  open = false,
  title,
  okText = "确定",
  cancelText = "取消",
  okButtonProps,
  cancelButtonProps,
  onOk,
  onCancel,
  footer,
  width,
  size,
  maskClosable = false,
  keyboard = true,
  closable = true,
  destroyOnClose = false,
  destroyOnHidden = false,
  confirmLoading = false,
  zIndex,
  bodyStyle,
  styles,
  style,
  className,
  children,
  extra,
  afterOpenChange,
  container,
}: ModalProps) {
  const { dialogRef, surfaceRef, state, closing, finishClose } =
    useDialogTransition(open);
  const [okPending, setOkPending] = useState(false);
  const pointerDownOnMaskRef = useRef(false);

  const busy = Boolean(confirmLoading || okButtonProps?.loading || okPending);
  const shouldDestroy =
    (destroyOnClose || destroyOnHidden) && state === "closed" && !open;

  const handleOk = async () => {
    if (!onOk || busy) return;
    try {
      const result = onOk();
      if (result && typeof (result as Promise<unknown>).then === "function") {
        setOkPending(true);
        await result;
      }
    } finally {
      setOkPending(false);
    }
  };

  const showHeader = Boolean(title || extra || closable);

  let footerNode: ReactNode = null;
  if (footer === null) {
    footerNode = null;
  } else if (footer !== undefined) {
    footerNode = <div className="px-5 pb-5">{footer}</div>;
  } else if (onOk || onCancel) {
    footerNode = (
      <div className="flex items-center justify-end gap-2.5 border-t border-[var(--separator)] px-5 py-3.5">
        {onCancel ? (
          <Button
            disabled={busy || cancelButtonProps?.disabled}
            onClick={onCancel}
          >
            {cancelText}
          </Button>
        ) : null}
        {onOk ? (
          <Button
            variant="primary"
            danger={okButtonProps?.danger}
            loading={busy}
            disabled={okButtonProps?.disabled}
            onClick={() => void handleOk()}
          >
            {okText}
          </Button>
        ) : null}
      </div>
    );
  }

  return portalModal(
    <dialog
      ref={dialogRef}
      data-state={state}
      style={{
        width: resolveModalWidth(width, size),
        zIndex,
        ...styles?.root,
        ...style,
      }}
      className="ui-modal"
      onCancel={(e) => {
        e.preventDefault();
        e.stopPropagation();
        if (e.target !== dialogRef.current) return;
        if (keyboard && !busy && open) onCancel?.();
      }}
      onPointerDown={(e) => {
        pointerDownOnMaskRef.current = e.target === dialogRef.current;
      }}
      onClick={(e) => {
        e.stopPropagation();
        const startedOnMask = pointerDownOnMaskRef.current;
        pointerDownOnMaskRef.current = false;
        if (
          startedOnMask &&
          e.target === dialogRef.current &&
          maskClosable &&
          !busy &&
          open
        ) {
          onCancel?.();
        }
      }}
      onKeyDown={(e) => {
        if (e.nativeEvent.isComposing) return;
        if (e.key === "Escape" && open) {
          e.preventDefault();
          e.stopPropagation();
          if (keyboard && !busy) onCancel?.();
        }
      }}
    >
      <div
        ref={surfaceRef}
        tabIndex={-1}
        inert={closing || undefined}
        onAnimationEnd={(e) => {
          if (e.target === e.currentTarget) {
            if (closing) {
              finishClose();
              afterOpenChange?.(false);
            } else if (open) {
              afterOpenChange?.(true);
            }
          }
        }}
        className={cn("ui-modal-surface", className)}
      >
        {showHeader ? (
          <header className="flex min-h-13 shrink-0 items-center justify-between gap-3 border-b border-[var(--separator)] px-5 py-3">
            <div className="min-w-0 flex-1 text-[16px] font-semibold leading-[22px] text-[var(--label-primary)]">
              {title}
            </div>
            <div className="flex shrink-0 items-center gap-2">
              {extra}
              {closable ? (
                <button
                  type="button"
                  aria-label="关闭对话框"
                  disabled={busy}
                  onClick={onCancel}
                  className="grid size-7 cursor-pointer place-items-center rounded-[8px] border-0 bg-transparent p-0 text-[var(--label-secondary)] transition-colors duration-140 hover:enabled:bg-[var(--fill-tertiary)] hover:enabled:text-[var(--label-primary)] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <X size={16} strokeWidth={1.75} />
                </button>
              ) : null}
            </div>
          </header>
        ) : null}
        <div
          style={{ ...styles?.body, ...bodyStyle }}
          className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-5 text-[14px] leading-5 text-[var(--label-primary)]"
        >
          {shouldDestroy ? null : children}
        </div>
        {footerNode}
      </div>
    </dialog>,
    container,
  );
}
