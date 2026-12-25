import { useEffect, useState } from "react";
export const api = (
  import.meta.env.VITE_OPSPILOT_API ||
  (import.meta.env.DEV ? "http://127.0.0.1:8000" : "")
).replace(/\/$/, "");
const key = import.meta.env.VITE_OPSPILOT_API_KEY;
export async function request<T>(
  path: string,
  body?: unknown,
  method = body ? "POST" : "GET",
  timeout = 15000,
  headers: Record<string, string> = {},
): Promise<T> {
  const response = await fetch(api + path, {
    method,
    headers: {
      ...(key ? { "X-API-Key": key } : {}),
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...headers,
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeout),
  });
  if (!response.ok) {
    const detail = (await response.json().catch(() => ({}))).detail;
    throw Error(
      response.status === 401
        ? "Access denied. Sign in again or check the API key."
        : Array.isArray(detail)
          ? detail.map((x) => x.loc.slice(1).join(" ") + " " + x.msg).join(", ")
          : detail || "API error " + response.status,
    );
  }
  return path.endsWith(".md")
    ? ((await response.text()) as T)
    : response.status === 204
      ? (undefined as T)
      : response.json();
}
export type Me = {
  authenticated: boolean;
  sso: boolean;
  name?: string;
  role?: string;
  shared?: boolean;
};
export function message(e: unknown) {
  return e instanceof TypeError
    ? "Cannot reach " +
        (api || location.origin) +
        ". Check the API address and run opspilot serve."
    : e instanceof Error
      ? e.message
      : "Request failed";
}
export function useData<T>(path: string, revision: number) {
  const [state, set] = useState<{
    path: string;
    revision: number;
    data?: T;
    error?: string;
  }>();
  useEffect(() => {
    let current = true;
    request<T>(path)
      .then((data) => {
        if (current) set({ path, revision, data });
      })
      .catch((e) => {
        if (current) set({ path, revision, error: message(e) });
      });
    return () => {
      current = false;
    };
  }, [path, revision]);
  return state?.path === path && state.revision === revision
    ? state
    : { data: undefined, error: undefined };
}
export type Incident = {
  id: string;
  title: string;
  summary: string;
  owner: string;
  status: string;
  severity: string;
  affected_services: string[];
  updated_at: string;
  events: { id: string }[];
  action_items: {
    id: string;
    description: string;
    owner: string;
    status: string;
  }[];
  claims: {
    id: string;
    statement: string;
    status: string;
    evidence_ids: string[];
  }[];
};
export const date = (value: string) =>
  new Date(value).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
