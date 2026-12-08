"use client";
import type { ReactNode } from "react";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";

export function FormField({
  label, htmlFor, description, error, required, className, labelExtra, children,
}: {
  label: ReactNode; htmlFor?: string; description?: ReactNode; error?: ReactNode;
  required?: boolean; className?: string; labelExtra?: ReactNode; children: ReactNode;
}) {
  return (
    <div className={cn("space-y-1.5", className)}>
      <div className="flex items-center justify-between gap-2">
        <Label htmlFor={htmlFor} className="text-xs font-medium">
          {label}
          {required && <span className="ml-0.5 text-destructive">*</span>}
        </Label>
        {labelExtra}
      </div>
      {children}
      {description && <p className="text-[11px] text-muted-foreground">{description}</p>}
      {error && <p className="text-[11px] text-destructive">{error}</p>}
    </div>
  );
}

export function SwitchField({
  label, description, checked, onCheckedChange, disabled, className,
}: {
  label: ReactNode; description?: ReactNode; checked: boolean;
  onCheckedChange: (checked: boolean) => void; disabled?: boolean; className?: string;
}) {
  return (
    <div className={cn("flex items-center justify-between gap-4", className)}>
      <div className="space-y-0.5">
        <div className="text-sm font-medium leading-none">{label}</div>
        {description && <p className="text-xs text-muted-foreground">{description}</p>}
      </div>
      <Switch checked={checked} onCheckedChange={onCheckedChange} disabled={disabled} />
    </div>
  );
}
