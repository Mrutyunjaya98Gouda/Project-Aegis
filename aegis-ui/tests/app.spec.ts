// The pages in a browser, with an imitated daemon. desktop-smoke.py tests the real program.
import AxeBuilder from "@axe-core/playwright";
import { type Page, expect, test } from "@playwright/test";
import type { Device } from "../src/daemon";

const DISK: Device = {
  id: "aaaa1111",
  port: "1-1",
  vendor_id: 0x46f4,
  product_id: 1,
  manufacturer: "Maker",
  product: "Disk",
  serial: "S1",
  kind: "storage",
  functions: ["disk"],
  status: "waiting",
  access: null,
  reason: "",
  scan: { outcome: "clean", bytes_total: 2 ** 24, bytes_read: 2 ** 24, findings: [], error: "" },
};

const KEYBOARD: Device = {
  ...DISK,
  id: "bbbb2222",
  port: "1-2",
  product: "Keyboard",
  kind: "other",
  functions: ["keyboard"],
  scan: null,
};

const STATUS = {
  response: "status",
  version: "0.2.0",
  uptime_secs: 5,
  enforcing: true,
  rules: 7,
  audit_entries: 3,
  warnings: [] as string[],
};

interface Daemon {
  devices: Device[];
  status: typeof STATUS;
  /** If set, every request fails with it. */
  down?: string;
  /** If set, every action fails with it. */
  refuse?: string;
}

async function open(page: Page, daemon: Partial<Daemon>) {
  const state: Daemon = { devices: [], status: STATUS, ...daemon };
  const actions: unknown[] = [];
  await page.exposeFunction("daemon", (command: string, args: any) => {
    if (state.down) return { error: state.down };
    if (command === "devices") return { ok: state.devices };
    if (command !== "ask") return { error: `unknown command ${command}` };
    if (args.request.request === "status") return { ok: state.status };
    if (args.request.request === "audit_log") {
      const entry = { seq: 1, time: 1e9, event: "device_connected", actor: "aegis" };
      return { ok: { entries: [{ ...entry, description: "A device came", metadata: { a: 1 } }] } };
    }
    actions.push(args.request);
    return state.refuse ? { error: state.refuse } : { ok: { response: "done" } };
  });
  await page.addInitScript(() => {
    (window as any).__TAURI_INTERNALS__ = {
      invoke: async (command: string, args: unknown) => {
        const answer = await (window as any).daemon(command, args);
        if (answer.error) throw answer.error;
        return answer.ok;
      },
    };
  });
  await page.goto("/");
  return { state, actions };
}

const card = (page: Page, name: string) => page.getByRole("article", { name });

test("a disk can be used read-only or with writing", async ({ page }) => {
  const { actions } = await open(page, { devices: [DISK] });
  await card(page, "Maker Disk").getByRole("button", { name: "Use read-only" }).click();
  await expect.poll(() => actions).toHaveLength(1);
  await card(page, "Maker Disk").getByRole("button", { name: "Use with writing" }).click();
  await expect.poll(() => actions).toEqual([
    { request: "approve", id: "aaaa1111", access: "read_only", accept_risk: false },
    { request: "approve", id: "aaaa1111", access: "read_write", accept_risk: false },
  ]);
});

test("a keyboard says what it can do, and has no disk buttons", async ({ page }) => {
  const { actions } = await open(page, { devices: [KEYBOARD] });
  const keyboard = card(page, "Maker Keyboard");
  await expect(keyboard).toContainText("It can act as: keyboard");
  await expect(keyboard.getByRole("button")).toHaveText(["Switch on", "Block"]);
  await keyboard.getByRole("button", { name: "Switch on" }).click();
  await expect
    .poll(() => actions)
    .toEqual([{ request: "approve", id: "bbbb2222", access: "full", accept_risk: false }]);
});

test("a device in quarantine needs a confirmation first", async ({ page }) => {
  const findings = [{ rule: "Autorun", description: "Starts a program", offset: 1536 }];
  const { actions } = await open(page, {
    devices: [
      { ...DISK, status: "quarantined", scan: { ...DISK.scan!, outcome: "findings", findings } },
    ],
  });
  const disk = card(page, "Maker Disk");
  await expect(disk).toContainText("Autorun: Starts a program");
  const approve = disk.getByRole("button", { name: "Use read-only" });
  await expect(approve).toBeDisabled();
  await disk.getByRole("checkbox").check();
  await approve.click();
  await expect
    .poll(() => actions)
    .toEqual([{ request: "approve", id: "aaaa1111", access: "read_only", accept_risk: true }]);
  // The confirmation is for one decision only.
  await expect(disk.getByRole("checkbox")).not.toBeChecked();
});

test("a failed scan is not shown as clean", async ({ page }) => {
  const scan = { ...DISK.scan!, outcome: "failed" as const, bytes_read: 0, error: "Read error" };
  await open(page, { devices: [{ ...DISK, status: "quarantined", scan }] });
  await expect(card(page, "Maker Disk")).toContainText("Scan failed, 0 of 16 MiB read. Read error");
  await expect(card(page, "Maker Disk")).not.toContainText("no rule matched");
});

test("an approved disk can be ejected or blocked", async ({ page }) => {
  const { actions } = await open(page, {
    devices: [{ ...DISK, status: "approved", access: "read_only" }],
  });
  const disk = card(page, "Maker Disk");
  await expect(disk).toContainText("On, read-only");
  await expect(disk.getByRole("button")).toHaveText(["Eject", "Block"]);
  await disk.getByRole("button", { name: "Eject" }).click();
  await expect.poll(() => actions).toEqual([{ request: "eject", id: "aaaa1111" }]);
});

test("a refusal by the daemon is shown", async ({ page }) => {
  await open(page, { devices: [DISK], refuse: "the disk is in use" });
  await card(page, "Maker Disk").getByRole("button", { name: "Block" }).click();
  await expect(page.getByRole("alert")).toHaveText("the disk is in use");
});

test("nothing looks protected while the daemon does not answer", async ({ page }) => {
  const { state } = await open(page, { devices: [DISK] });
  await expect(page.getByText("New USB devices stay off")).toBeVisible();
  state.down = "Aegis is not running";
  await expect(page.getByRole("alert")).toContainText("Aegis is not running");
  await expect(page.getByText("New USB devices stay off")).toBeHidden();
  await expect(page.getByRole("article")).toHaveCount(0);
});

test("missing enforcement and warnings are shown", async ({ page }) => {
  await open(page, { status: { ...STATUS, enforcing: false, warnings: ["The audit log is full"] } });
  await expect(page.getByRole("alert")).toContainText("NOT PROTECTED");
  await expect(page.getByRole("alert")).toContainText("The audit log is full");
});

test("a device name cannot add to the page", async ({ page }) => {
  const product = "<img src=x onerror=alert(1)><button>Safe</button>";
  await open(page, { devices: [{ ...DISK, product }] });
  await expect(page.getByRole("heading", { level: 3 })).toHaveText(`Maker ${product}`);
  await expect(page.locator("img")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Safe" })).toHaveCount(0);
});

test("the history shows entries of the audit log", async ({ page }) => {
  await open(page, {});
  await page.getByRole("button", { name: "History" }).click();
  await page.getByText("A device came").click();
  await expect(page.getByText("device_connected, by aegis")).toBeVisible();
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`no accessibility faults that a program can find (${colorScheme})`, async ({ page }) => {
    await page.emulateMedia({ colorScheme });
    await open(page, {
      devices: [DISK, { ...KEYBOARD, status: "quarantined", reason: "It poses as a disk" }],
    });
    await expect(page.getByRole("article")).toHaveCount(2);
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    await page.getByRole("button", { name: "History" }).click();
    await expect(page.getByText("A device came")).toBeVisible();
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  });
}
