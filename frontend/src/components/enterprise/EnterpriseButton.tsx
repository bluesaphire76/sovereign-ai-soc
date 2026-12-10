"use client";

import Link from "next/link";
import type { ButtonHTMLAttributes, MouseEventHandler, ReactNode } from "react";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";

export type EnterpriseButtonTone =
  | "primary"
  | "info"
  | "secondary"
  | "success"
  | "warning"
  | "danger"
  | "executive"
  | "ghost";

export type EnterpriseButtonSize = "xs" | "sm" | "md";

type EnterpriseButtonProps = Pick<
  ButtonHTMLAttributes<HTMLButtonElement>,
  "autoFocus" | "name" | "value" | "aria-expanded" | "aria-controls"
> & {
  children: ReactNode;
  href?: string;
  onClick?: MouseEventHandler<HTMLButtonElement>;
  disabled?: boolean;
  tone?: EnterpriseButtonTone;
  size?: EnterpriseButtonSize;
  icon?: ReactNode;
  iconPosition?: "start" | "end";
  className?: string;
  type?: "button" | "submit" | "reset";
  ariaLabel?: string;
  ariaPressed?: boolean;
  title?: string;
};

export const ENTERPRISE_BUTTON_TONE_CLASSES: Record<EnterpriseButtonTone, string> = {
  primary:
    "border-transparent bg-cyan-500 text-slate-950 hover:bg-cyan-400",
  info: cx(SOC_TONE_CLASSES.primary.badge, "hover:bg-cyan-900"),
  secondary:
    "border-slate-700 bg-slate-900 text-slate-200 hover:border-slate-600 hover:bg-slate-800/70",
  success:
    "border-emerald-800 bg-emerald-950 text-emerald-200 hover:bg-emerald-900",
  warning:
    "border-orange-800 bg-orange-950 text-orange-200 hover:bg-orange-900",
  danger:
    "border-red-800 bg-red-950/60 text-red-200 hover:bg-red-950",
  executive:
    "border-violet-800 bg-violet-950 text-violet-200 hover:bg-violet-900",
  ghost:
    "border-transparent bg-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100",
};

const sizeClasses: Record<EnterpriseButtonSize, string> = {
  xs: "h-8 px-2.5 text-xs",
  sm: "h-9 px-3 text-sm",
  md: "h-10 px-4 text-sm",
};

export default function EnterpriseButton({
  children,
  href,
  onClick,
  disabled = false,
  tone = "secondary",
  size = "sm",
  icon,
  iconPosition = "start",
  className,
  type = "button",
  ariaLabel,
  ariaPressed,
  title,
  autoFocus,
  name,
  value,
  "aria-expanded": ariaExpanded,
  "aria-controls": ariaControls,
}: EnterpriseButtonProps) {
  const classes = cx(
    "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg border font-medium transition disabled:cursor-not-allowed disabled:opacity-40",
    SOC_CONTROL_CLASSES.focus,
    ENTERPRISE_BUTTON_TONE_CLASSES[tone],
    sizeClasses[size],
    className
  );

  if (href) {
    if (disabled) {
      return (
        <span
          aria-disabled="true"
          aria-label={ariaLabel}
          title={title}
          className={cx(classes, "cursor-not-allowed opacity-40")}
        >
          {iconPosition === "start" && icon}
          {children}
          {iconPosition === "end" && icon}
        </span>
      );
    }

    return (
      <Link href={href} aria-label={ariaLabel} title={title} className={classes}>
        {iconPosition === "start" && icon}
        {children}
        {iconPosition === "end" && icon}
      </Link>
    );
  }

  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      aria-label={ariaLabel}
      aria-pressed={ariaPressed}
      aria-expanded={ariaExpanded}
      aria-controls={ariaControls}
      title={title}
      autoFocus={autoFocus}
      name={name}
      value={value}
      className={classes}
    >
      {iconPosition === "start" && icon}
      {children}
      {iconPosition === "end" && icon}
    </button>
  );
}
