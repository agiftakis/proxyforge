import { forwardRef, type ButtonHTMLAttributes } from "react";

const variants = {
  default: "border-line-strong text-fg hover:bg-hover",
  primary: "border-accent/60 bg-accent/15 text-accent hover:bg-accent/25",
  ghost: "border-transparent text-muted hover:bg-hover hover:text-fg",
  danger: "border-danger/50 bg-danger/10 text-danger hover:bg-danger/20",
};

interface Props extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: keyof typeof variants;
}

export const Button = forwardRef<HTMLButtonElement, Props>(function Button(
  { variant = "default", className = "", ...props },
  ref,
) {
  return (
    <button
      ref={ref}
      type="button"
      className={`inline-flex h-7 items-center gap-1.5 rounded border px-2.5 text-sm font-medium transition-colors disabled:pointer-events-none disabled:opacity-40 ${variants[variant]} ${className}`}
      {...props}
    />
  );
});
