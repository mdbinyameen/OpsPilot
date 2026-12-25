import { Inbox, TriangleAlert } from "lucide-react";
export function Badge({ value }: { value: string }) {
  return <span className={"badge " + value}>{value.replace(/_/g, " ")}</span>;
}
export function Empty({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div className="empty">
      <Inbox size={32} />
      <h2>{title}</h2>
      {children}
    </div>
  );
}
export function Feedback({ error }: { error?: string }) {
  return error ? (
    <p role="alert">
      <TriangleAlert />
      {error}
    </p>
  ) : (
    <p role="status">Loading records…</p>
  );
}
