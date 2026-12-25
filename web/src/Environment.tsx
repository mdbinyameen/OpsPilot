import { useEffect, useRef, useState } from "react";
import "../../src/opspilot/environment.js";
import { message, request } from "./api";
import { Feedback } from "./common";

type Snapshot = {
  observed_at: string | null;
  sources: unknown[];
  monitor?: { state: string };
};

export function Environment({ revision }: { revision: number }) {
  const host = useRef<HTMLDivElement>(null);
  const [data, setData] = useState<Snapshot>();
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    let timer: number;
    async function load() {
      try {
        const latest = await request<Snapshot>("/environment");
        if (active) {
          setError("");
          setData((old) =>
            JSON.stringify(old) === JSON.stringify(latest) ? old : latest,
          );
        }
      } catch (e) {
        if (active) setError(message(e));
      } finally {
        if (active) timer = window.setTimeout(load, 10000);
      }
    }
    void load();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [revision]);
  useEffect(() => {
    if (!host.current || !data) return;
    const panel =
      host.current.firstElementChild ??
      document.createElement("opspilot-environment");
    const snapshot =
      error && data.monitor
        ? { ...data, monitor: { ...data.monitor, state: "Offline" } }
        : data;
    Object.assign(panel, { data: snapshot });
    if (!panel.isConnected) host.current.replaceChildren(panel);
  }, [data, error]);
  return (
    <>
      {(!data || error) && <Feedback error={error} />}
      <div ref={host} />
    </>
  );
}
