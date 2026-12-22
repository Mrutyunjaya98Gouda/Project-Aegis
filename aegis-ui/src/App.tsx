import { useCallback, useEffect, useState } from "react";
import { type AuditEntry, type Device, type Status, getDevices, getLog, getStatus } from "./daemon";
import { DeviceCard } from "./DeviceCard";

const REFRESH_MS = 1500;

export function App() {
  const [page, setPage] = useState<"devices" | "log">("devices");
  const [status, setStatus] = useState<Status>();
  const [devices, setDevices] = useState<Device[]>([]);
  const [problem, setProblem] = useState("");

  const refresh = useCallback(async () => {
    try {
      const [status, devices] = await Promise.all([getStatus(), getDevices()]);
      setStatus(status);
      setDevices(devices);
      setProblem("");
    } catch (e) {
      // Old information would look as if the protection still worked.
      setStatus(undefined);
      setDevices([]);
      setProblem(String(e));
    }
  }, []);
  useRepeated(refresh);

  const undecided = devices.filter((d) => d.status === "waiting" || d.status === "quarantined");
  const others = devices.filter((d) => !undecided.includes(d));

  return (
    <>
      <header>
        <h1>Aegis</h1>
        <nav>
          <button aria-current={page === "devices" && "page"} onClick={() => setPage("devices")}>
            Devices
          </button>
          <button aria-current={page === "log" && "page"} onClick={() => setPage("log")}>
            History
          </button>
        </nav>
      </header>
      <main>
        <Protection status={status} problem={problem} />
        {page === "log" ? (
          <History />
        ) : (
          status && (
            <>
              <h2>Needs a decision</h2>
              {undecided.length === 0 && <p className="quiet">No device is waiting.</p>}
              {undecided.map((d) => (
                <DeviceCard key={d.id} device={d} refresh={refresh} />
              ))}
              {others.length > 0 && <h2>Other devices</h2>}
              {others.map((d) => (
                <DeviceCard key={d.id} device={d} refresh={refresh} />
              ))}
            </>
          )
        )}
      </main>
    </>
  );
}

function Protection({ status, problem }: { status?: Status; problem: string }) {
  if (problem) {
    return (
      <section className="banner bad" role="alert">
        <strong>The protection cannot be checked</strong>
        <p>{problem}</p>
      </section>
    );
  }
  if (!status) return <p className="quiet">Asking Aegis…</p>;
  const good = status.enforcing && status.warnings.length === 0;
  return (
    <section className={`banner ${good ? "good" : "bad"}`} role={good ? "status" : "alert"}>
      <strong>
        {status.enforcing
          ? "New USB devices stay off until you approve them"
          : "NOT PROTECTED: new USB devices are switched on without a check"}
      </strong>
      {status.warnings.map((warning) => (
        <p key={warning}>{warning}</p>
      ))}
      <p>
        Version {status.version}, {status.rules} scan rules
      </p>
    </section>
  );
}

function History() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [problem, setProblem] = useState("");
  const refresh = useCallback(async () => {
    try {
      setEntries(await getLog());
      setProblem("");
    } catch (e) {
      setEntries([]);
      setProblem(String(e));
    }
  }, []);
  useRepeated(refresh);

  return (
    <>
      <h2>History</h2>
      <p className="quiet">
        The newest 200 entries. This page does not check the log for changes. To do that, run{" "}
        <code>sudo aegisctl verify-log</code>.
      </p>
      {problem && <p role="alert">{problem}</p>}
      <ul className="log">
        {entries.map((entry) => (
          <li key={entry.seq}>
            <time dateTime={new Date(entry.time * 1000).toISOString()}>
              {new Date(entry.time * 1000).toLocaleString()}
            </time>
            <details>
              <summary>{entry.description}</summary>
              <p>
                {entry.event}, by {entry.actor}
              </p>
              <pre>{JSON.stringify(entry.metadata, null, 2)}</pre>
            </details>
          </li>
        ))}
      </ul>
    </>
  );
}

/** Calls it now, and again some time after each call has ended. */
function useRepeated(call: () => Promise<void>) {
  useEffect(() => {
    let timer: number | undefined;
    let stopped = false;
    const run = async () => {
      await call();
      if (!stopped) timer = window.setTimeout(run, REFRESH_MS);
    };
    void run();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [call]);
}
