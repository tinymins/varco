import {
  type RefObject,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";

export type OverlayState = "open" | "closing" | "closed";

export function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

function resolveOverlayState(open: boolean, closing: boolean): OverlayState {
  if (open) return "open";
  if (closing) return "closing";
  return "closed";
}

/**
 * Lifecycle state machine for native `<dialog>` modals (Sheets & Alerts).
 * Coordinates `showModal()`, keeps the top-layer dialog alive during exit
 * animations via `data-state="closing"`, and closes cleanly on animation end.
 */
export function useDialogTransition(open: boolean, closeFallbackMs = 240) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const surfaceRef = useRef<HTMLDivElement>(null);
  const [closing, setClosing] = useState(false);

  useLayoutEffect(() => {
    const node = dialogRef.current;
    if (!node) return;

    if (open) {
      setClosing(false);
      if (!node.open) {
        node.showModal();
        node.scrollLeft = 0;
        node.scrollTop = 0;
        surfaceRef.current?.focus({ preventScroll: true });
      }
      return;
    }

    if (!node.open) {
      setClosing(false);
      return;
    }

    if (prefersReducedMotion()) {
      node.close();
      setClosing(false);
      return;
    }

    setClosing(true);
    const timer = window.setTimeout(() => {
      if (node.open) node.close();
      setClosing(false);
    }, closeFallbackMs);

    return () => window.clearTimeout(timer);
  }, [open, closeFallbackMs]);

  const finishClose = useCallback(() => {
    if (!closing) return;
    const node = dialogRef.current;
    if (node?.open) node.close();
    setClosing(false);
  }, [closing]);

  const state = resolveOverlayState(open, closing);

  return { dialogRef, surfaceRef, state, closing, finishClose };
}

/**
 * Lifecycle state machine for non-`<dialog>` floating overlays (Popovers, Menus).
 * Keeps `mounted === true` while `state === "closing"` so exit keyframes can play
 * before unmounting from the DOM.
 */
export function usePresenceTransition(open: boolean, closeFallbackMs = 200) {
  const [mounted, setMounted] = useState(false);
  const [closing, setClosing] = useState(false);

  useLayoutEffect(() => {
    if (open) {
      setMounted(true);
      setClosing(false);
      return;
    }

    if (!mounted) return;

    if (prefersReducedMotion()) {
      setMounted(false);
      setClosing(false);
      return;
    }

    setClosing(true);
    const timer = window.setTimeout(() => {
      setMounted(false);
      setClosing(false);
    }, closeFallbackMs);

    return () => window.clearTimeout(timer);
  }, [open, mounted, closeFallbackMs]);

  const finishClose = useCallback(() => {
    if (!closing) return;
    setMounted(false);
    setClosing(false);
  }, [closing]);

  const state = resolveOverlayState(open, closing);

  return { mounted, state, closing, finishClose };
}

/**
 * Smoothly transitions container height when dynamic inner content grows or
 * shrinks inside an already-open overlay, suppressing intermediate scrollbars.
 */
export function useSmoothHeight(
  active: boolean,
  durationMs = 240,
): {
  clipRef: RefObject<HTMLDivElement | null>;
  measureRef: RefObject<HTMLDivElement | null>;
} {
  const clipRef = useRef<HTMLDivElement>(null);
  const measureRef = useRef<HTMLDivElement>(null);
  const lastHeightRef = useRef<number | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    if (!active) {
      lastHeightRef.current = null;
      if (clipRef.current) {
        clipRef.current.style.height = "";
        clipRef.current.classList.remove("is-morphing");
      }
      return;
    }

    const inner = measureRef.current;
    const clip = clipRef.current;
    if (!inner || !clip) return;

    const reducedMotion = prefersReducedMotion();

    const observer = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      const nextHeight = Math.ceil(
        entry.borderBoxSize[0]?.blockSize ?? inner.offsetHeight,
      );
      const prevHeight = lastHeightRef.current;
      lastHeightRef.current = nextHeight;

      if (
        reducedMotion ||
        prevHeight === null ||
        prevHeight === 0 ||
        Math.abs(nextHeight - prevHeight) < 2
      ) {
        return;
      }

      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }

      clip.classList.add("is-morphing");
      clip.style.height = `${prevHeight}px`;
      void clip.offsetHeight;
      clip.style.height = `${nextHeight}px`;

      timerRef.current = window.setTimeout(() => {
        clip.style.height = "";
        clip.classList.remove("is-morphing");
        timerRef.current = null;
      }, durationMs);
    });

    observer.observe(inner);
    return () => {
      observer.disconnect();
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, [active, durationMs]);

  return { clipRef, measureRef };
}
