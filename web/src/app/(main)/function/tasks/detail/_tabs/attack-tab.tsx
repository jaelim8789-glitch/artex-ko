"use client";

import * as React from "react";

import { CrosshairIcon, RefreshCw } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

// Target-side of MITRE ATT&CK Enterprise, kill-chain order — must mirror
// agent.AttackTactics in agent/attack.go (the API keys off the same names).
const TACTICS = [
  "recon",
  "resource-dev",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "c2",
  "exfiltration",
  "impact",
] as const;

type AttackCoverage = { tactics: Record<string, number>; covered: number; total: number };

const EMPTY: AttackCoverage = { tactics: {}, covered: 0, total: TACTICS.length };

export function AttackTab({ taskId }: { taskId: string }) {
  const t = useTranslations("taskDetail.attackTab");
  const [data, setData] = React.useState<AttackCoverage>(EMPTY);
  const [loaded, setLoaded] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  const [refreshKey, setRefreshKey] = React.useState(0);
  const requestRef = React.useRef(0);

  // Same refresh cadence as the other live tabs: load now, then poll.
  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is an explicit manual-reload trigger.
  React.useEffect(() => {
    let active = true;
    const request = ++requestRef.current;
    const load = async () => {
      setLoading(true);
      try {
        const next = await api.attackCoverage(taskId);
        if (!active || requestRef.current !== request) return;
        setData({ tactics: next.tactics ?? {}, covered: next.covered ?? 0, total: next.total ?? TACTICS.length });
        setFailed(false);
      } catch (error) {
        // transient backend hiccup: keep the last good snapshot, but say so
        if (!active || requestRef.current !== request) return;
        console.warn("attack coverage load failed", error);
        setFailed(true);
      } finally {
        if (active && requestRef.current === request) {
          setLoading(false);
          setLoaded(true);
        }
      }
    };
    void load();
    const timer = setInterval(() => void load(), 10_000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [taskId, refreshKey]);

  const total = data.total || TACTICS.length;
  const max = Math.max(1, ...TACTICS.map((tactic) => data.tactics[tactic] ?? 0));

  const body = (() => {
    if (!loaded) {
      return (
        <div className="py-14 text-center">
          <Spinner className="mx-auto" />
        </div>
      );
    }
    return (
      <div className="flex flex-col gap-1.5">
        {TACTICS.map((tactic, index) => {
          const count = data.tactics[tactic] ?? 0;
          const hit = count > 0;
          return (
            <Tooltip key={tactic}>
              <TooltipTrigger asChild>
                <div className="flex items-center gap-3">
                  <span className="w-6 shrink-0 text-right font-mono text-muted-foreground text-xs tabular-nums">
                    {index + 1}
                  </span>
                  <span
                    className={cn(
                      "w-44 shrink-0 truncate text-xs",
                      hit ? "font-medium text-foreground" : "text-muted-foreground",
                    )}
                  >
                    {t(`tactic.${tactic}`)}
                  </span>
                  <div className="h-4 min-w-0 flex-1 overflow-hidden rounded-sm bg-muted">
                    <div
                      className={cn("h-full rounded-sm", hit ? "bg-emerald-500" : "bg-transparent")}
                      style={{ width: hit ? `${Math.max(4, (count / max) * 100)}%` : 0 }}
                    />
                  </div>
                  <span
                    className={cn(
                      "w-10 shrink-0 text-right font-mono text-xs tabular-nums",
                      hit ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground",
                    )}
                  >
                    {count}
                  </span>
                  <Badge
                    variant="outline"
                    className={cn(
                      "w-14 shrink-0 justify-center text-[10px]",
                      hit
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                        : "text-muted-foreground",
                    )}
                  >
                    {hit ? t("covered") : t("uncovered")}
                  </Badge>
                </div>
              </TooltipTrigger>
              <TooltipContent side="left">{t("hint", { count })}</TooltipContent>
            </Tooltip>
          );
        })}
      </div>
    );
  })();

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="flex items-center gap-2 font-medium text-sm">
            <CrosshairIcon className="size-4" />
            {t("title")}
          </h2>
          <p className="text-muted-foreground text-xs">{t("subtitle", { covered: data.covered, total })}</p>
        </div>
        <Button size="sm" variant="outline" disabled={loading} onClick={() => setRefreshKey((current) => current + 1)}>
          <RefreshCw data-icon="inline-start" className={cn(loading && "animate-spin")} />
          {t("refresh")}
        </Button>
      </div>

      {failed && <p className="text-destructive text-xs">{t("error")}</p>}

      <Card className="py-0">
        <CardContent className="scrollbar-thin scrollbar-track-transparent overflow-auto p-4">{body}</CardContent>
      </Card>
    </div>
  );
}
