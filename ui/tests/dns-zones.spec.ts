import { expect, test, type Page } from "@playwright/test";
import type { DNSConfig } from "../lib/api";

const revision = (counter: number) => `0123456789abcdef.${counter}`;
const help = "Zones whose interfaces may send DNS queries to containd (UDP and TCP, IPv4 and IPv6). Empty means every interface. Enforced by the firewall; when the firewall is not enforcing, DNS answers every zone. Loopback is always allowed. Changes apply to new queries; existing flows are not cut.";

type Options = {
  config?: DNSConfig;
  rejectFirst?: boolean;
  conflictFirst?: boolean;
};

async function mockDNS(page: Page, options: Options = {}) {
  let config: DNSConfig = structuredClone(options.config ?? {
    enabled: true,
    listenPort: 5353,
    upstreamServers: ["192.0.2.53"],
    listenZones: ["lan"],
    cacheEntries: 16,
  });
  let counter = 1;
  const writes: { body: DNSConfig; revision: string | undefined }[] = [];

  await page.addInitScript(() => {
    localStorage.setItem("containd.auth.role", "admin");
    localStorage.setItem("containd.auth.token", "test-token");
  });
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname.replace("/api/v1", "");
    if (path === "/auth/me" || path === "/auth/session") {
      return route.fulfill({ json: { id: "admin", username: "containd", role: "admin" } });
    }

    if (request.method() === "POST" && path === "/services/dns") {
      const body = request.postDataJSON() as DNSConfig;
      writes.push({ body, revision: request.headers()["x-containd-if-revision"] });
      if (options.rejectFirst && writes.length === 1) {
        return route.fulfill({
          status: 400,
          json: {
            error: "invalid configuration",
            detail: 'services.dns.listenZones: zone "ghost" is not configured; choose a configured zone.',
          },
        });
      }
      if (options.conflictFirst && writes.length === 1) {
        config = { ...config, cacheEntries: 19 };
        counter++;
        return route.fulfill({
          status: 412,
          json: { code: "config_revision_mismatch", error: "changed", currentRevision: revision(counter) },
        });
      }
      config = body;
      counter++;
      return route.fulfill({
        json: config,
        headers: {
          "X-Containd-Revision": revision(counter),
          "X-Containd-Config": "staged",
        },
      });
    }

    const body = path.startsWith("/auth/")
      ? { id: "admin", username: "containd", role: "admin" }
      : path === "/services/status"
        ? { faults: [] }
        : path === "/services/dns"
          ? config
          : path === "/zones"
            ? [{ name: "lan" }, { name: "wan" }]
            : {};
    return route.fulfill({
      json: body,
      headers: { "X-Containd-Revision": revision(counter) },
    });
  });
  return { writes };
}

async function openDNS(page: Page) {
  const loaded = page.waitForResponse((response) =>
    new URL(response.url()).pathname === "/api/v1/services/dns" &&
    response.request().method() === "GET",
  );
  await page.goto("/system/services/dns/");
  await loaded;
}

test("DNS zone scope loads from inventory and saves without replacing other DNS settings", async ({ page }) => {
  const server = await mockDNS(page);
  await openDNS(page);

  await expect(page.getByText(help, { exact: true })).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "lan", exact: true })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "wan", exact: true })).not.toBeChecked();
  await page.getByRole("checkbox", { name: "lan", exact: true }).uncheck();
  await page.getByRole("checkbox", { name: "wan", exact: true }).check();

  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(() => server.writes.length).toBe(1);
  expect(server.writes[0].body).toEqual({
    enabled: true,
    listenPort: 5353,
    upstreamServers: ["192.0.2.53"],
    listenZones: ["wan"],
    cacheEntries: 16,
  });
});

test("empty DNS zone scope is shown as Every interface", async ({ page }) => {
  await mockDNS(page, { config: {
    enabled: false,
    listenPort: 53,
    upstreamServers: [],
    listenZones: [],
    cacheEntries: 0,
  } });
  await openDNS(page);

  await expect(page.getByRole("status").filter({ hasText: "Every interface" })).toHaveText("Every interface");
  await expect(page.getByRole("checkbox", { name: "lan", exact: true })).not.toBeChecked();
  await expect(page.getByRole("checkbox", { name: "wan", exact: true })).not.toBeChecked();
});

test("DNS validation error stays inline and the invalid saved zone can be repaired", async ({ page }) => {
  const server = await mockDNS(page, {
    config: {
      enabled: true,
      listenPort: 5353,
      upstreamServers: ["192.0.2.53"],
      listenZones: ["ghost"],
      cacheEntries: 16,
    },
    rejectFirst: true,
  });
  await openDNS(page);

  const missingZone = page.getByRole("checkbox", { name: "ghost (not configured)", exact: true });
  await expect(missingZone).toBeChecked();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  const error = page.getByRole("main", { name: "DNS" }).getByRole("alert")
    .filter({ hasText: "services.dns.listenZones" });
  await expect(error).toContainText('zone "ghost" is not configured');
  await expect(error).toContainText("choose a configured zone");
  await expect(missingZone).toBeChecked();
  await expect(page.locator("textarea")).toHaveValue("192.0.2.53");

  await missingZone.uncheck();
  await page.getByRole("checkbox", { name: "lan", exact: true }).check();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(() => server.writes.length).toBe(2);
  expect(server.writes[1].body).toEqual({
    enabled: true,
    listenPort: 5353,
    upstreamServers: ["192.0.2.53"],
    listenZones: ["lan"],
    cacheEntries: 16,
  });
});

test("DNS zone edits survive a revision conflict and can be saved after review", async ({ page }) => {
  const server = await mockDNS(page, { conflictFirst: true });
  await openDNS(page);

  await page.getByRole("checkbox", { name: "wan", exact: true }).check();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Configuration changed since you loaded it")).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "lan", exact: true })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "wan", exact: true })).toBeChecked();

  await page.getByRole("button", { name: "Keep my edits", exact: true }).click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(() => server.writes.length).toBe(2);
  expect(server.writes[1]).toMatchObject({
    revision: revision(2),
    body: { listenZones: ["lan", "wan"] },
  });
});
