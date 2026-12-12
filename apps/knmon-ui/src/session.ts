import type { TraceEvent } from "./types";

export function serializeTraceLine(event: TraceEvent): string
{
  return JSON.stringify(event.bufferPreview == null ? { ...event, bufferPreview: "" } : event) + "\n";
}

export function buildJsonl(events: TraceEvent[]): string
{
  return events.map(serializeTraceLine).join("");
}

export function estimateSessionBytes(events: TraceEvent[]): number {
  return new TextEncoder().encode(buildJsonl(events)).length;
}

export function downloadJsonl(events: TraceEvent[]): void
{
  const jsonl = buildJsonl(events);
  const blob = new Blob([jsonl], { type: "application/x-ndjson" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  anchor.href = url;
  anchor.download = `knmon-session-${stamp}.jsonl`;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
