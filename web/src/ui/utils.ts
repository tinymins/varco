import {
  type ReactNode,
  type ReactPortal,
  type RefObject,
  useLayoutEffect,
} from "react";
import { createPortal } from "react-dom";

export type ClassValue =
  | string
  | number
  | boolean
  | null
  | undefined
  | ClassValue[];

export function cn(...inputs: ClassValue[]): string {
  const out: string[] = [];
  const push = (val: ClassValue): void => {
    if (!val) return;
    if (typeof val === "string" || typeof val === "number") {
      const trimmed = String(val).trim();
      if (trimmed) out.push(trimmed);
      return;
    }
    if (Array.isArray(val)) {
      for (const item of val) push(item);
    }
  };
  for (const input of inputs) push(input);
  return out.join(" ");
}

export function portalModal(
  node: ReactNode,
  container?: HTMLElement | null,
): ReactPortal | null {
  if (typeof document === "undefined") return null;
  return createPortal(node, container ?? document.body);
}

export function portalFloating(
  node: ReactNode,
  anchorEl?: HTMLElement | null,
): ReactPortal | null {
  if (typeof document === "undefined") return null;
  const target = anchorEl?.closest("dialog") ?? document.body;
  return createPortal(node, target);
}

export type Placement =
  | "top"
  | "topLeft"
  | "topRight"
  | "topCenter"
  | "top-start"
  | "top-end"
  | "bottom"
  | "bottomLeft"
  | "bottomRight"
  | "bottomCenter"
  | "bottom-start"
  | "bottom-end"
  | "left"
  | "right";

export interface TopLayerPositionOptions {
  active: boolean;
  anchorRef: RefObject<HTMLElement | null>;
  floatingRef: RefObject<HTMLElement | null>;
  placement?: Placement;
  gap?: number;
  gutter?: number;
  matchTriggerWidth?: boolean;
  fitViewport?: boolean;
  maxHeightCap?: number;
  onOutOfView?: () => void;
}

function parsePlacement(placement: Placement): {
  side: "top" | "bottom" | "left" | "right";
  align: "start" | "center" | "end";
} {
  switch (placement) {
    case "topLeft":
    case "top-start":
      return { side: "top", align: "start" };
    case "topRight":
    case "top-end":
      return { side: "top", align: "end" };
    case "top":
    case "topCenter":
      return { side: "top", align: "center" };
    case "bottomLeft":
    case "bottom-start":
      return { side: "bottom", align: "start" };
    case "bottomRight":
    case "bottom-end":
      return { side: "bottom", align: "end" };
    case "left":
      return { side: "left", align: "center" };
    case "right":
      return { side: "right", align: "center" };
    default:
      return { side: "bottom", align: "center" };
  }
}

export function useTopLayerPosition({
  active,
  anchorRef,
  floatingRef,
  placement = "bottomLeft",
  gap = 6,
  gutter = 8,
  matchTriggerWidth = false,
  fitViewport = false,
  maxHeightCap,
  onOutOfView,
}: TopLayerPositionOptions): void {
  useLayoutEffect(() => {
    const anchor = anchorRef.current;
    const floating = floatingRef.current;
    if (!active || !anchor || !floating) return;

    try {
      if (!floating.matches(":popover-open")) {
        floating.showPopover();
      }
    } catch {
      // Ignore if popover API is unsupported in non-browser environment
    }

    const { side, align } = parsePlacement(placement);

    function position() {
      const anchorEl = anchorRef.current;
      const menuEl = floatingRef.current;
      if (!anchorEl || !menuEl) return;

      const rect = anchorEl.getBoundingClientRect();
      const vw = document.documentElement.clientWidth;
      const vh = document.documentElement.clientHeight;

      if (matchTriggerWidth) {
        menuEl.style.minWidth = `${Math.min(rect.width, vw - 2 * gutter)}px`;
      }

      if (side === "left" || side === "right") {
        const spaceRight = vw - rect.right - gap - gutter;
        const spaceLeft = rect.left - gap - gutter;
        let finalSide = side;
        const naturalW = menuEl.offsetWidth;
        if (
          side === "right" &&
          spaceRight < naturalW &&
          spaceLeft > spaceRight
        ) {
          finalSide = "left";
        } else if (
          side === "left" &&
          spaceLeft < naturalW &&
          spaceRight > spaceLeft
        ) {
          finalSide = "right";
        }
        const x =
          finalSide === "right"
            ? rect.right + gap
            : rect.left - gap - menuEl.offsetWidth;
        const y = rect.top + (rect.height - menuEl.offsetHeight) / 2;
        menuEl.style.left = `${Math.max(gutter, Math.min(x, vw - menuEl.offsetWidth - gutter))}px`;
        menuEl.style.top = `${Math.max(gutter, Math.min(y, vh - menuEl.offsetHeight - gutter))}px`;
        menuEl.style.transformOrigin =
          finalSide === "right" ? "left center" : "right center";
        return;
      }

      const below = vh - rect.bottom - gap - gutter;
      const above = rect.top - gap - gutter;
      const naturalHeight = menuEl.scrollHeight + 2;
      const cap = maxHeightCap ?? vh - 2 * gutter;

      let placeTop = side === "top";
      if (
        side === "bottom" &&
        below < Math.min(cap, naturalHeight) &&
        above > below
      ) {
        placeTop = true;
      } else if (
        side === "top" &&
        above < Math.min(cap, naturalHeight) &&
        below > above
      ) {
        placeTop = false;
      }

      if (fitViewport || maxHeightCap !== undefined) {
        const avail = placeTop ? above : below;
        menuEl.style.maxHeight = `${Math.max(96, Math.min(cap, avail))}px`;
      }

      const floatW = menuEl.offsetWidth;
      const floatH = menuEl.offsetHeight;

      let x = rect.left;
      let originX = "left";
      if (align === "end") {
        x = rect.right - floatW;
        originX = "right";
      } else if (align === "center") {
        x = rect.left + (rect.width - floatW) / 2;
        originX = "center";
      }

      const y = placeTop ? rect.top - gap - floatH : rect.bottom + gap;
      const originY = placeTop ? "bottom" : "top";

      menuEl.style.left = `${Math.max(gutter, Math.min(x, vw - floatW - gutter))}px`;
      menuEl.style.top = `${Math.max(gutter, Math.min(y, vh - floatH - gutter))}px`;
      menuEl.style.transformOrigin = `${originX} ${originY}`;
    }

    position();

    const visibility = onOutOfView
      ? new IntersectionObserver(([entry]) => {
          if (entry && !entry.isIntersecting) onOutOfView();
        })
      : null;
    visibility?.observe(anchor);

    const resizeObserver = new ResizeObserver(position);
    resizeObserver.observe(anchor);
    resizeObserver.observe(floating);
    document.addEventListener("scroll", position, true);
    window.addEventListener("resize", position);

    return () => {
      visibility?.disconnect();
      resizeObserver.disconnect();
      document.removeEventListener("scroll", position, true);
      window.removeEventListener("resize", position);
    };
  }, [
    active,
    anchorRef,
    floatingRef,
    placement,
    gap,
    gutter,
    matchTriggerWidth,
    fitViewport,
    maxHeightCap,
    onOutOfView,
  ]);
}
