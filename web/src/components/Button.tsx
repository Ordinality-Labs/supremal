import type { ComponentChildren, JSX, Ref } from "preact";

export interface ButtonProps extends Omit<JSX.HTMLAttributes<HTMLButtonElement>, "type" | "class" | "className"> {
  type?: "button" | "submit" | "reset";
  className?: string;
  pressed?: boolean;
  expanded?: boolean;
  buttonRef?: Ref<HTMLButtonElement>;
  children?: ComponentChildren;
}

export function Button({
  type = "button",
  className,
  pressed,
  expanded,
  buttonRef,
  children,
  ...rest
}: ButtonProps) {
  const cls = className ? `btn ${className}` : "btn";
  return (
    <button
      ref={buttonRef}
      type={type}
      class={cls}
      aria-pressed={pressed === undefined ? undefined : pressed ? "true" : "false"}
      aria-expanded={expanded === undefined ? undefined : expanded ? "true" : "false"}
      {...rest}
    >
      {children}
    </button>
  );
}
