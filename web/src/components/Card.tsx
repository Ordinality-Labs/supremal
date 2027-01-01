import type { ComponentChildren } from "preact";

export interface CardProps {
  as?: "section" | "div" | "li";
  className?: string;
  labelledBy?: string;
  children?: ComponentChildren;
}

export function Card({ as = "section", className, labelledBy, children }: CardProps) {
  const cls = className ? `card ${className}` : "card";
  if (as === "li") {
    return (
      <li class={cls} aria-labelledby={labelledBy}>
        {children}
      </li>
    );
  }
  if (as === "div") {
    return (
      <div class={cls} aria-labelledby={labelledBy}>
        {children}
      </div>
    );
  }
  return (
    <section class={cls} aria-labelledby={labelledBy}>
      {children}
    </section>
  );
}
