import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";
import ts from "typescript";

function load(name)
{
  const exports = {};
  const source = fs.readFileSync(new URL(`../../apps/knmon-ui/src/${name}.ts`, import.meta.url), "utf8");
  const options = { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 };
  vm.runInNewContext(ts.transpileModule(source, { compilerOptions: options }).outputText, { exports, TextEncoder });
  return exports;
}

const { buildTraceIssueGroups, compileTraceQuery } = load("traceQuery");
const { buildTraceTimeline, buildTraceThreadGroups } = load("traceViews");
const { buildTraceHighlightState } = load("traceHighlights");
const { buildJsonl, estimateSessionBytes } = load("session");

function row(eventId, overrides = {})
{
  return { eventId, pid: 2, tid: 3, process: "sample.exe", module: "sample.dll", api: "Example",
    relativeTimeMs: 0, durationUs: 1, error: null, arguments: [], tags: [], ...overrides };
}

function checkSelection(events, group)
{
  const query = compileTraceQuery(group.clauses, group.matchMode ?? "all");
  assert.equal(query.invalidClauses.length, 0, group.id);
  const ids = events.filter(query.matches).map((event) => event.eventId);
  assert.deepEqual(ids, Array.from(group.eventIds), group.id);
  assert.equal(ids.length, group.count ?? group.eventCount, group.id);
}

test("a decode issue counts calls once per status, even with repeated failed arguments", () =>
{
  const events = [row(1, { arguments: ["unreadable_memory", "unreadable_memory", "truncated"]
    .map((decodeStatus) => ({ decodeStatus })) })];
  const groups = buildTraceIssueGroups(events, 100);
  assert.equal(groups.length, 2);
  for (const group of groups)
  {
    checkSelection(events, group);
    assert.equal(group.samples.length, 1);
  }
});

test("error groups distinguish domains, message prefixes and empty messages", () =>
{
  const error = { kind: "win32", code: "0x00000005", message: "Access denied" };
  const events = [row(1, { error }), row(2, { error: { ...error, message: "Access denied here" } }),
    row(3, { error: { ...error, kind: "winsock" } }), row(4, { error: { ...error, message: "" } }), row(5)];
  const groups = buildTraceIssueGroups(events, 100);
  assert.equal(groups.filter((group) => group.kind === "error").length, 4);
  for (const group of groups)
  {
    checkSelection(events, group);
  }
});

test("missing identities and case variants drill down to their own grouped calls", () =>
{
  const error = { kind: "win32", code: "0x00000005", message: "Access denied" };
  const events = [row(1, { process: "", module: "", api: "", durationUs: 100, error }),
    row(2, { durationUs: 100, error }), row(3, { process: "SAMPLE.EXE", module: "SAMPLE.DLL", api: "example", durationUs: 100, error })];
  for (const group of [...buildTraceThreadGroups(events, 100), ...buildTraceIssueGroups(events, 100)])
  {
    checkSelection(events, group);
  }
});

test("timeline boundaries are inclusive at the start and exclusive at the end", () =>
{
  for (const times of [[0, 0.9999, 1, 1.001], [0.1, 4.0999, 4.1, 4.1001], [0.4, 1.3999, 1.4, 2.4]])
  {
    const events = times.map((relativeTimeMs, index) => row(index + 1, { relativeTimeMs }));
    const timeline = buildTraceTimeline(events, 100);
    for (const bucket of timeline.buckets)
    {
      checkSelection(events, bucket);
    }
  }
});

test("long timelines keep the final event within the visible bucket count", () =>
{
  const events = Array.from({ length: 100 }, (_, index) => row(index + 1, { relativeTimeMs: index * 3600000 }));
  const timeline = buildTraceTimeline(events, 100);
  assert.ok(timeline.buckets.length <= 37);
  assert.equal(timeline.buckets.at(-1).eventIds.at(-1), 100);
});

test("highlight filters match the same calls as the summary", () =>
{
  const events = ["sendto", "recvfrom", "SEND", "Example", "  Unknown "].map((api, index) =>
    row(index + 1, { api, durationUs: index === 1 ? 99.9 : 100 }));
  for (const group of buildTraceHighlightState(events, 100).summaries)
  {
    if (group.count > 0)
    {
      checkSelection(events, group);
    }
  }
});

test("JSONL size includes normalized previews, UTF-8 and exactly one newline per row", () =>
{
  const events = [row(1), row(2, { bufferPreview: "\uAC00\uD83D\uDE80" })];
  const expected = events.map((event) => JSON.stringify({ ...event, bufferPreview: event.bufferPreview ?? "" }) + "\n").join("");
  assert.equal(buildJsonl(events), expected);
  assert.equal(estimateSessionBytes(events), Buffer.byteLength(expected));
  assert.equal(buildJsonl([]), "");
});
