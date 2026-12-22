import { useState } from "react";
import { type Access, type Action, type Device, type Scan, act } from "./daemon";

const STATUS: Record<Device["status"], string> = {
  trusted: "On since before Aegis started, not checked",
  busy: "Being checked",
  waiting: "Off, waiting",
  quarantined: "Off, in quarantine",
  approved: "On",
  blocked: "Blocked",
  ejected: "Ejected, you can unplug it",
};

const ACCESS: Record<Access, string> = {
  read_only: "On, read-only",
  read_write: "On, read and write",
  full: "On",
};

const hex = (id: number) => id.toString(16).padStart(4, "0");

export function DeviceCard({ device, refresh }: { device: Device; refresh: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const [acceptRisk, setAcceptRisk] = useState(false);

  const run = async (action: Action) => {
    setBusy(true);
    setProblem("");
    try {
      await act(device.id, action);
    } catch (e) {
      setProblem(String(e));
    }
    setAcceptRisk(false);
    await refresh();
    setBusy(false);
  };

  const { status } = device;
  const isDisk = device.kind === "storage";
  const quarantined = status === "quarantined";
  const canApprove = ["waiting", "quarantined", "blocked", "ejected"].includes(status);
  const approve = (access: Access, label: string) => (
    <button
      disabled={busy || (quarantined && !acceptRisk)}
      onClick={() => run({ request: "approve", access, accept_risk: quarantined && acceptRisk })}
    >
      {label}
    </button>
  );
  const button = (request: "block" | "eject" | "rescan", label: string) => (
    <button className={request} disabled={busy} onClick={() => run({ request })}>
      {label}
    </button>
  );
  const name = `${device.manufacturer} ${device.product}`.trim();

  return (
    <article className={status} aria-label={name || "Device without a name"}>
      <div className="title">
        <h3>{name || "No name"}</h3>
        <span className="status">
          {status === "approved" && device.access ? ACCESS[device.access] : STATUS[status]}
        </span>
      </div>
      <p>
        <strong>It can act as:</strong> {device.functions.join(" + ") || "unknown"}
      </p>
      {device.reason && <p className="reason">{device.reason}</p>}
      {device.scan && <ScanResult scan={device.scan} />}
      <p className="quiet">
        Port {device.port}, {hex(device.vendor_id)}:{hex(device.product_id)}
        {device.serial && `, serial ${device.serial}`}. The device chose its own name and numbers.
      </p>
      {quarantined && (
        <label>
          <input
            type="checkbox"
            checked={acceptRisk}
            disabled={busy}
            onChange={(e) => setAcceptRisk(e.target.checked)}
          />
          I know the risk and want to use it anyway
        </label>
      )}
      <div className="actions">
        {canApprove && isDisk && approve("read_only", "Use read-only")}
        {canApprove && isDisk && approve("read_write", "Use with writing")}
        {canApprove && !isDisk && approve("full", "Switch on")}
        {(status === "approved" || status === "trusted") && isDisk && button("eject", "Eject")}
        {canApprove && isDisk && button("rescan", "Scan again")}
        {status !== "blocked" && button("block", "Block")}
      </div>
      {problem && <p role="alert">{problem}</p>}
    </article>
  );
}

function ScanResult({ scan }: { scan: Scan }) {
  const mib = (bytes: number) => Math.floor(bytes / 2 ** 20).toLocaleString();
  const amount = `${mib(scan.bytes_read)} of ${mib(scan.bytes_total)} MiB read`;
  switch (scan.outcome) {
    case "clean":
      return <p>Scan: no rule matched, {amount}. This does not prove that the files are safe.</p>;
    case "partial":
      return <p>Scan: no rule matched in the part that was read, {amount}.</p>;
    case "failed":
      return (
        <p className="reason">
          Scan failed, {amount}. {scan.error}
        </p>
      );
    case "findings":
      return (
        <>
          <p className="reason">
            Scan: {scan.findings.length} finding(s), {amount}.
          </p>
          <ul>
            {scan.findings.map((f) => (
              <li key={`${f.rule} ${f.offset}`}>
                <code>{f.rule}</code>: {f.description} (at byte {f.offset.toLocaleString()})
              </li>
            ))}
          </ul>
        </>
      );
  }
}
