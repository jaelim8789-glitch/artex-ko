"use client";

import * as React from "react";

import { CrosshairIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { Settings } from "@/lib/types";

type NucleiSettings = {
  nuclei_enabled: boolean;
  nuclei_binary: string;
  nuclei_templates: string;
  nuclei_timeout_seconds: number;
  nuclei_rate_limit: number;
  nuclei_severity: string;
  nuclei_max_targets: number;
  nuclei_resolved_binary: string;
};

const EMPTY: NucleiSettings = {
  nuclei_enabled: false,
  nuclei_binary: "",
  nuclei_templates: "",
  nuclei_timeout_seconds: 600,
  nuclei_rate_limit: 0,
  nuclei_severity: "",
  nuclei_max_targets: 8,
  nuclei_resolved_binary: "",
};

// NucleiCard exposes the nuclei_scan bridge to operators. The card is additive:
// it only reads and writes nuclei_* settings, so it never disturbs the rest of
// the settings page's single PUT /api/settings save path.
export function NucleiCard() {
  const t = useTranslations("settingsPage");
  const [cfg, setCfg] = React.useState<NucleiSettings>(EMPTY);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    api
      .settings()
      .then((s) => {
        if (!alive) return;
        setCfg((prev) => ({ ...prev, ...(s as Partial<NucleiSettings>) }));
        setLoaded(true);
      })
      .catch(() => setLoaded(true));
    return () => {
      alive = false;
    };
  }, []);

  const save = (patch: Partial<NucleiSettings>) => {
    setSaving(true);
    api
      // nuclei_* keys are outside the shared Settings type; the PUT /api/settings
      // endpoint accepts them alongside the rest.
      .setSettings(patch as unknown as Partial<Settings>)
      .then((s) => {
        setCfg((prev) => ({ ...prev, ...patch, ...(s as Partial<NucleiSettings>) }));
        toast.success(t("toast.saveOk"));
      })
      .catch((e) => toast.error(t("toast.saveFailed", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <CrosshairIcon className="size-4" />
          {t("nuclei.title")}
        </CardTitle>
        <CardDescription>{t("nuclei.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="nuclei-enabled" className="text-sm font-normal text-muted-foreground">
            {cfg.nuclei_enabled ? t("webSearch.on") : t("webSearch.off")}
          </Label>
          <Switch
            id="nuclei-enabled"
            checked={cfg.nuclei_enabled}
            disabled={!loaded || saving}
            onCheckedChange={(v) => save({ nuclei_enabled: v })}
          />
        </div>

        <div className="flex flex-col gap-2">
          <Label htmlFor="nuclei-templates" className="text-sm font-normal text-muted-foreground">
            {t("nuclei.templatesLabel")}
          </Label>
          <Input
            id="nuclei-templates"
            value={cfg.nuclei_templates}
            disabled={!loaded || saving}
            placeholder={t("nuclei.templatesPlaceholder")}
            onChange={(e) => setCfg((p) => ({ ...p, nuclei_templates: e.target.value }))}
            onBlur={() => save({ nuclei_templates: cfg.nuclei_templates })}
          />
        </div>

        <div className="flex flex-col gap-2">
          <Label htmlFor="nuclei-binary" className="text-sm font-normal text-muted-foreground">
            {t("nuclei.binaryLabel")}
          </Label>
          <Input
            id="nuclei-binary"
            value={cfg.nuclei_binary}
            disabled={!loaded || saving}
            placeholder={cfg.nuclei_resolved_binary || "nuclei"}
            onChange={(e) => setCfg((p) => ({ ...p, nuclei_binary: e.target.value }))}
            onBlur={() => save({ nuclei_binary: cfg.nuclei_binary })}
          />
          {cfg.nuclei_resolved_binary && (
            <p className="text-muted-foreground font-mono text-xs">{cfg.nuclei_resolved_binary}</p>
          )}
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="flex flex-col gap-2">
            <Label htmlFor="nuclei-timeout" className="text-sm font-normal text-muted-foreground">
              {t("nuclei.timeoutLabel")}
            </Label>
            <Input
              id="nuclei-timeout"
              type="number"
              min={30}
              value={cfg.nuclei_timeout_seconds}
              disabled={!loaded || saving}
              onChange={(e) => setCfg((p) => ({ ...p, nuclei_timeout_seconds: Number(e.target.value) }))}
              onBlur={() => save({ nuclei_timeout_seconds: cfg.nuclei_timeout_seconds })}
            />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="nuclei-rate" className="text-sm font-normal text-muted-foreground">
              {t("nuclei.rateLabel")}
            </Label>
            <Input
              id="nuclei-rate"
              type="number"
              min={0}
              value={cfg.nuclei_rate_limit}
              disabled={!loaded || saving}
              onChange={(e) => setCfg((p) => ({ ...p, nuclei_rate_limit: Number(e.target.value) }))}
              onBlur={() => save({ nuclei_rate_limit: cfg.nuclei_rate_limit })}
            />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="nuclei-max" className="text-sm font-normal text-muted-foreground">
              {t("nuclei.maxTargetsLabel")}
            </Label>
            <Input
              id="nuclei-max"
              type="number"
              min={1}
              max={64}
              value={cfg.nuclei_max_targets}
              disabled={!loaded || saving}
              onChange={(e) => setCfg((p) => ({ ...p, nuclei_max_targets: Number(e.target.value) }))}
              onBlur={() => save({ nuclei_max_targets: cfg.nuclei_max_targets })}
            />
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <Label htmlFor="nuclei-severity" className="text-sm font-normal text-muted-foreground">
            {t("nuclei.severityLabel")}
          </Label>
          <Input
            id="nuclei-severity"
            value={cfg.nuclei_severity}
            disabled={!loaded || saving}
            placeholder="critical,high,medium"
            onChange={(e) => setCfg((p) => ({ ...p, nuclei_severity: e.target.value }))}
            onBlur={() => save({ nuclei_severity: cfg.nuclei_severity })}
          />
        </div>

        <p className="text-muted-foreground text-xs leading-relaxed">{t("nuclei.scopeNote")}</p>
        <Button
          variant="outline"
          size="sm"
          className="self-start"
          disabled={!loaded || saving}
          onClick={() => save({ nuclei_enabled: cfg.nuclei_enabled })}
        >
          {t("nuclei.reload")}
        </Button>
      </CardContent>
    </Card>
  );
}
