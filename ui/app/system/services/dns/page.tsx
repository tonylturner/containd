"use client";

import { useIsAdmin } from "../../../../hooks/useIsAdmin";
import { useAsyncRefresh } from "../../../../hooks/useAsyncRefresh";

import { revisionError, useConfigLoad, useConfigEditor, ConfigEditNotice } from "../../../../lib/use-config-editor";

import { useConfigRefresh } from "../../../../lib/use-config-refresh";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";

import { api, type DNSConfig, type ServicesStatus, type Zone } from "../../../../lib/api";
import { ServiceFaultBanner } from "../../../../components/ServiceFaultBanner";
import { Shell } from "../../../../components/Shell";
import { SaveStateLine } from "../../../../components/SaveStateLine";
import { useSaveAction } from "../../../../hooks/useSaveAction";
import { Skeleton } from "../../../../components/Skeleton";
import { ServiceHistory } from "../../../../components/TelemetryChart";
import { InfoTip } from "../../../../components/InfoTip";
import { ServiceStatusStrip } from "../service-presentation";
import { Disclosure } from "../../../../components/Disclosure";
import { Card } from "../../../../components/Card";
import { zoneLabel } from "../../../../lib/zones";

export default function DNSPage() {
  const isAdmin = useIsAdmin();
  const canEdit = isAdmin;
  const { canSave, loadError, checkLoaded } = useConfigLoad();
  const [servicesStatus, setServicesStatus] = useState<ServicesStatus | null>(null);
  const [zones, setZones] = useState<Zone[] | null>(null);
  const [unconfiguredZones, setUnconfiguredZones] = useState<string[]>([]);
  const status = servicesStatus?.dns ?? null;
  const { conflictProps, editor, cfg, setCfg, readConfig: adoptConfig, write, text, setText } = useConfigEditor<DNSConfig>({
    enabled: false,
    listenPort: 53,
    upstreamServers: [],
    cacheEntries: 0,
  }, false);
  const save = useSaveAction();
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(false);

  const { loading, refresh } = useAsyncRefresh(useCallback(async ({ keepEdits = true }: { keepEdits?: boolean } = {}) => {
    const svc = await api.getServicesStatus();
    setServicesStatus(svc);
    const [sSnapshot, zoneSnapshot] = await Promise.all([api.getDNS(), api.listZones()]);
    const s = (sSnapshot?.data ?? null);
    if (!checkLoaded(s)) return;
    setError(null);
    const zoneList = zoneSnapshot?.data ?? null;
    setZones(zoneList);
    setUnconfiguredZones(zoneList
      ? (s.listenZones ?? []).filter((name) => !zoneList.some((zone) => zone.name === name))
      : []);
    adoptConfig({ data: s, revision: sSnapshot?.revision ?? "" }, keepEdits);
    setLastUpdated(new Date());
  }, [adoptConfig, checkLoaded]));

  useConfigRefresh(refresh);

  useEffect(() => {
    if (!autoRefresh) return;
    const t = window.setInterval(() => {
      void refresh();
    }, 15_000);
    return () => window.clearInterval(t);
  }, [autoRefresh, refresh]);

  const upstreamText = text("upstreamServers", (cfg.upstreamServers ?? []).join("\n"));
  const configuredZoneNames = new Set((zones ?? []).map((zone) => zone.name));
  const missingZoneNames = Array.from(new Set([
    ...unconfiguredZones,
    ...(cfg.listenZones ?? []).filter((name) => !configuredZoneNames.has(name)),
  ]));
  const zoneChoices = (zones ?? []).map((zone) => ({ name: zone.name, label: zoneLabel(zone) })).concat(
    missingZoneNames.map((name) => ({ name, label: zones === null ? name : `${name} (not configured)` })),
  );

  async function onSave() {
    if (!canEdit || !canSave || loading) return;
    setError(null);
    const saved = await save.run("save", () => write((base, submitted) => api.setDNS(base, { ...submitted, upstreamServers: upstreamText.split("\n").map((s) => s.trim()).filter(Boolean) }), { replace: data => data }), {
      success: "DNS settings staged — commit to apply.",
      failure: "Failed to save DNS settings.",
    });
    if (!saved) return;
    await refresh();
    if (!saved.ok) setError(revisionError(saved));
  }

  return (
    <Shell
      title="DNS"
      actions={
        <div className="flex items-center gap-2">
          <button
            onClick={() => refresh({ keepEdits: false })}
            className="rounded-xs border bg-(--surface2) px-3 py-1.5 text-sm text-(--text) transition-ui"
          >
            Refresh
          </button>
          {canEdit && (
            <button
              onClick={onSave}
              disabled={!canSave || loading || save.pending !== null}
              className="rounded-xs bg-(--amber) px-3 py-1.5 text-sm font-medium text-white transition-ui hover:brightness-110 disabled:opacity-60"
            >
              {save.pending ? "Saving\u2026" : "Save"}
            </button>
          )}
          <label className="ml-2 flex items-center gap-2 text-xs text-(--text)">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="h-4 w-4 rounded-sm bg-(--surface)"
            />
            Auto
          </label>
        </div>
      }
    >
      <ServiceFaultBanner status={servicesStatus} loading={loading} only={["dns"]} />
      {loadError && <p role="alert" className="mb-4 text-sm text-red-400">{loadError}</p>}
      <ConfigEditNotice {...conflictProps} onReload={() => refresh({ keepEdits: false })} superseded={editor.superseded} />
      <ServiceStatusStrip configured={canSave ? cfg.enabled : undefined} running={status?.running}
        attention={!status ? "Live service status unavailable — use Refresh to retry" : status.last_error || status.fault?.message || (status.state === "faulted" ? "Service faulted" : undefined)}
        updated={status?.last_render} />
      {!canEdit && (
        <div className="mb-4 rounded-xs border bg-(--surface) px-4 py-3 text-sm text-(--text)">
          View-only mode: configuration changes are disabled.
        </div>
      )}
      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-400">
          {error}
        </div>
      )}
      <p className="mb-4 text-xs text-(--text-muted)">
        Last updated: {lastUpdated ? lastUpdated.toLocaleTimeString() : "\u2014"} {autoRefresh ? "(auto)" : ""}
      </p>

      <div className="mb-4 flex items-center justify-between rounded-lg border bg-(--surface) px-3 py-2 text-xs text-(--text)">
        <span>Related LAN services</span>
        <Link href="/dhcp/" className="text-emerald-400 hover:text-emerald-400/80">
          DHCP server &rarr;
        </Link>
      </div>

      <Card>
        <h2 className="text-lg font-semibold text-(--text)">Resolver</h2>
        <p className="mt-1 text-sm text-(--text)">
          Forward DNS queries to upstream servers. Leave upstreams empty to use the container resolver. Changes restart dnsmasq.
        </p>

        <div className="mt-4 grid gap-3 md:grid-cols-2">
          <label className="flex items-center gap-2 text-sm text-(--text)">
            <input
              type="checkbox"
              checked={cfg.enabled ?? false}
              disabled={!canEdit || !canSave}
              onChange={(e) =>
                setCfg((c) => ({ ...c, enabled: e.target.checked }))
              }
              className="h-4 w-4"
            />
            Enable DNS resolver
            <InfoTip label="DNS listens on wildcard IPv4 and IPv6 addresses; firewall listen zones control client access." />
          </label>

          <fieldset className="md:col-span-2">
            <legend className="flex items-center gap-2 text-xs uppercase tracking-wide text-(--text-muted)">
              Listen zones
            </legend>
            <p id="dns-listen-zones-help" className="mt-1 max-w-4xl text-xs text-(--text-muted)">
              Zones whose interfaces may send DNS queries to containd (UDP and TCP, IPv4 and IPv6). Empty means every interface. Enforced by the firewall; when the firewall is not enforcing, DNS answers every zone. Loopback is always allowed. Changes apply to new queries; existing flows are not cut.
            </p>
            <div className="mt-2 flex flex-wrap gap-x-4 gap-y-2 text-sm text-(--text)">
              {zoneChoices.map((zone) => (
                <label key={zone.name} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={(cfg.listenZones ?? []).includes(zone.name)}
                    disabled={!canEdit || !canSave}
                    aria-describedby="dns-listen-zones-help"
                    onChange={(e) => setCfg((c) => ({
                      ...c,
                      listenZones: e.target.checked
                        ? [...(c.listenZones ?? []), zone.name]
                        : (c.listenZones ?? []).filter((name) => name !== zone.name),
                    }))}
                    className="h-4 w-4"
                  />
                  {zone.label}
                </label>
              ))}
            </div>
            {canSave && (cfg.listenZones ?? []).length === 0 && (
              <p role="status" className="mt-2 text-xs text-(--text)">Every interface</p>
            )}
            {canSave && (zones === null
              ? <p className="mt-1 text-xs text-(--text-dim)">Zone inventory unavailable; saved selections are unchanged.</p>
              : zones.length === 0 && <p className="mt-1 text-xs text-(--text-dim)">No configured zones are available to select.</p>)}
          </fieldset>

          <div className="md:col-span-2">
            <label className="flex items-center gap-2 text-xs uppercase tracking-wide text-(--text-muted)">
              Upstream Servers (one per line)
              <InfoTip label="Upstream DNS servers used for resolution." />
            </label>
            <textarea
              rows={5}
              value={upstreamText}
              disabled={!canEdit || !canSave}
              onChange={(e) => setText("upstreamServers", e.target.value)}
              placeholder={"1.1.1.1\n8.8.8.8"}
              className="mt-1 w-full input-industrial"
            />
          </div>

          <details className="md:col-span-2 rounded-xs border bg-(--surface) px-4 py-3" open={(cfg.listenPort ?? 53) !== 53 || (cfg.cacheEntries ?? 0) !== 0}>
            <summary className="cursor-pointer text-sm text-(--text)"><span>Advanced options</span>{((cfg.listenPort ?? 53) !== 53 || (cfg.cacheEntries ?? 0) !== 0) && <span className="ml-2 text-xs text-(--text-muted)">Configured settings</span>}</summary>
            <div className="mt-3 grid gap-3 md:grid-cols-2">
              <div>
                <label className="flex items-center gap-2 text-xs uppercase tracking-wide text-(--text-muted)">
                  Listen Port
                  <InfoTip label="Local port for the DNS resolver (default 53)." />
                </label>
                <input
                  type="number"
                  value={cfg.listenPort ?? 53}
                  disabled={!canEdit || !canSave}
                  onChange={(e) =>
                    setCfg((c) => ({ ...c, listenPort: Number(e.target.value) }))
                  }
                  className="mt-1 w-full input-industrial"
                />
              </div>

              <div>
                <label className="flex items-center gap-2 text-xs uppercase tracking-wide text-(--text-muted)">
                  Cache entries
                  <InfoTip label="Number of cached entries (0–10000). Zero uses dnsmasq’s default of 150 entries." />
                </label>
                <input
                  type="number"
                  min={0}
                  max={10000}
                  step={1}
                  aria-label="Cache entries"
                  value={cfg.cacheEntries ?? 0}
                  disabled={!canEdit || !canSave}
                  onChange={(e) =>
                    setCfg((c) => ({ ...c, cacheEntries: Number(e.target.value) }))
                  }
                  className="mt-1 w-full input-industrial"
                />
              </div>
            </div>
          </details>
        </div>

        <SaveStateLine state={save.state} saved="staged — commit to apply." />
      </Card>
      <Card className="mb-4">
        <h2 className="text-base font-semibold text-(--text)">Activity</h2>
        <h3 className="text-sm font-semibold text-(--text)">Live runtime status</h3>
        {loading ? (
          <div className="mt-3">
            <Skeleton className="h-20 w-full" />
          </div>
        ) : !status ? (
          <div role="status" className="mt-3 text-sm text-(--text-muted)">
            Unknown — live service status unavailable.
            <button type="button" onClick={() => refresh()} className="ml-2 underline">Retry</button>
          </div>
        ) : (
          <div className="mt-3 grid gap-2 text-sm text-(--text) md:grid-cols-2">
            <div>
              Installed:{" "}
              <span className="text-(--text)">
                {typeof status?.installed === "boolean" ? (status.installed ? "yes" : "no") : "Unknown"}
              </span>
            </div>
            <div>
              Running:{" "}
              <span className="text-(--text)">{typeof status?.running === "boolean" ? (status.running ? "yes" : "no") : "Unknown"}</span>
            </div>

            {status?.last_error ? (
              <div className="md:col-span-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-400">
                {status.last_error}
              </div>
            ) : null}
            <div className="md:col-span-2"><ServiceHistory service="dns" title="DNS events per minute" /></div>
            <div className="md:col-span-2">
              <h3 className="text-sm">Troubleshooting</h3>
              <Disclosure title="Service details" indicator={status.pid === undefined || !status.config_path ? "Some details unknown" : undefined}>
              <p>Software: dnsmasq</p>
              <p>Process ID: {status.pid ?? "Unknown"}</p>
              <div className="md:col-span-2">
                Generated settings file:{" "}
                <span className="text-(--text)">
                  {status?.config_path ?? "(unknown)"}
                </span>
              </div>
            </Disclosure>
            </div>
          </div>
        )}
      </Card>
    </Shell>
  );
}
