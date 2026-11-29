"use client";

import * as React from "react";

import { BotIcon, CompassIcon, CpuIcon, Loader2Icon } from "lucide-react";

import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import type { LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

export type TaskAgentRole = "planner" | "worker" | "mainagent";

const INHERIT_VALUE = "__inherit__";

interface RoleLLMSelectorsProps {
  profiles: LLMProfile[];
  value: Partial<Record<TaskAgentRole, number | null | undefined>>;
  onChange: (role: TaskAgentRole, profileId: number | null) => void;
  inheritLabel: string;
  disabled?: boolean;
  savingRoles?: ReadonlySet<TaskAgentRole>;
  compact?: boolean;
  className?: string;
}

export function RoleLLMSelectors({
  profiles,
  value,
  onChange,
  inheritLabel,
  disabled = false,
  savingRoles,
  compact = false,
  className,
}: RoleLLMSelectorsProps) {
  const roles: { key: TaskAgentRole; label: string; hint: string; icon: React.ComponentType<{ className?: string }> }[] = [
    {
      key: "planner",
      label: t("Planner"),
      hint: t("Planning & goal decomposition"),
      icon: CompassIcon,
    },
    {
      key: "worker",
      label: t("Workers"),
      hint: t("Parallel execution intents"),
      icon: CpuIcon,
    },
    {
      key: "mainagent",
      label: t("Main agent"),
      hint: t("Task chat & steering"),
      icon: BotIcon,
    },
  ];

  const profilesById = React.useMemo(() => new Map(profiles.map((p) => [Number(p.id), p])), [profiles]);

  return (
    <div className={cn("grid gap-2.5", className)}>
      <div className={cn("grid gap-2.5", compact ? "grid-cols-1" : "sm:grid-cols-3")}>
        {roles.map((role) => {
          const Icon = role.icon;
          const rawId = value[role.key];
          const selectedValue = rawId && rawId > 0 ? String(rawId) : INHERIT_VALUE;
          const isSaving = savingRoles?.has(role.key) ?? false;
          const missingSelected = rawId != null && rawId > 0 && !profilesById.has(rawId);

          return (
            <div
              key={role.key}
              className={cn(
                "flex gap-2 rounded-lg border bg-background/60 p-2.5",
                compact ? "items-center justify-between" : "flex-col",
              )}
            >
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-xs font-medium">
                  <Icon className="size-3.5 shrink-0 text-muted-foreground" />
                  <span className="truncate">{role.label}</span>
                  {isSaving && <Loader2Icon className="size-3 animate-spin text-muted-foreground" />}
                </div>
                {!compact && <p className="mt-0.5 truncate text-[11px] text-muted-foreground">{role.hint}</p>}
              </div>
              <Select
                value={selectedValue}
                onValueChange={(next) => onChange(role.key, next === INHERIT_VALUE ? null : Number(next))}
                disabled={disabled || isSaving}
              >
                <SelectTrigger size="sm" className={cn(compact ? "w-52 shrink-0" : "w-full")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value={INHERIT_VALUE}>{inheritLabel}</SelectItem>
                    {missingSelected && rawId != null && (
                      <SelectItem value={String(rawId)} disabled>
                        {t("Profile #{id}", { id: rawId })}
                      </SelectItem>
                    )}
                    {profiles.map((profile) => (
                      <SelectItem key={profile.id} value={profile.id}>
                        <span className="truncate">
                          {profile.name}
                          {profile.model ? ` · ${profile.model}` : ""}
                        </span>
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>
          );
        })}
      </div>
      <p className="text-[11px] text-muted-foreground">
        {t("Goal decomposition automatically inherits the Planner model.")}
      </p>
    </div>
  );
}
