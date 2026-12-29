import { useEffect, useRef, type CSSProperties, type ReactNode } from "react";

interface Props {
  titleId: string;
  onClose: () => void;
  dismissDisabled?: boolean;
  style?: CSSProperties;
  children: ReactNode;
}

/** Accessible shared dialog wrapper: Escape close, backdrop mousedown close, focus restore & scroll lock. */
export function ModalFrame({ titleId, onClose, dismissDisabled = false, style, children }: Props) {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const onCloseRef = useRef(onClose);
  const disabledRef = useRef(dismissDisabled);

  onCloseRef.current = onClose;
  disabledRef.current = dismissDisabled;

  useEffect(() => {
    const prevActive = document.activeElement as HTMLElement | null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    dialogRef.current?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !disabledRef.current) {
        e.stopPropagation();
        onCloseRef.current();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKeyDown);
      prevActive?.focus?.();
    };
  }, []);

  return (
    <div
      className="cl-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !disabledRef.current) {
          onCloseRef.current();
        }
      }}
    >
      <div ref={dialogRef} tabIndex={-1} className="cl-card cl-modal" style={style}>
        {children}
      </div>
    </div>
  );
}
