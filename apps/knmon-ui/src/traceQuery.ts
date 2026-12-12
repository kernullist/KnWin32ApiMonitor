import type { TraceEvent } from "./types";

export type TraceQueryField =
  | "api"
  | "module"
  | "process"
  | "pid"
  | "tid"
  | "relativeTimeMs"
  | "tag"
  | "returnValue"
  | "error"
  | "errorKind"
  | "errorCode"
  | "errorMessage"
  | "argument"
  | "durationUs"
  | "decodeStatus";

export type TraceQueryOperator =
  | "contains"
  | "equals"
  | "not_equals"
  | "starts_with"
  | "exists"
  | "missing"
  | "greater_than"
  | "greater_or_equal"
  | "less_than";

export type TraceQueryMatchMode = "all" | "any";

export interface TraceQueryClause {
  id: string;
  field: TraceQueryField;
  operator: TraceQueryOperator;
  value: string;
}

export interface TraceQueryOption<T extends string> {
  id: T;
  label: string;
}

export interface InvalidTraceQueryClause {
  id: string;
  reason: string;
}

export interface CompiledTraceQuery {
  activeClauseCount: number;
  invalidClauses: InvalidTraceQueryClause[];
  matches: (event: TraceEvent) => boolean;
}

export interface TraceIssueSample {
  eventId: number;
  module: string;
  api: string;
  message: string;
}

export interface TraceIssueGroup {
  id: string;
  kind: "error" | "decode" | "duration" | "module_api";
  label: string;
  detail: string;
  count: number;
  eventIds: number[];
  samples: TraceIssueSample[];
  clauses: Array<Omit<TraceQueryClause, "id">>;
}

export const traceQueryFieldOptions: Array<TraceQueryOption<TraceQueryField>> = [
  { id: "api", label: "API" },
  { id: "module", label: "Module" },
  { id: "process", label: "Process" },
  { id: "pid", label: "PID" },
  { id: "tid", label: "TID" },
  { id: "relativeTimeMs", label: "Time" },
  { id: "tag", label: "Tag" },
  { id: "returnValue", label: "Return" },
  { id: "error", label: "Error" },
  { id: "errorKind", label: "Error domain" },
  { id: "errorCode", label: "Error code" },
  { id: "errorMessage", label: "Error message" },
  { id: "argument", label: "Argument" },
  { id: "durationUs", label: "Duration" },
  { id: "decodeStatus", label: "Decode" }
];

export const traceQueryOperatorOptions: Array<TraceQueryOption<TraceQueryOperator>> = [
  { id: "contains", label: "contains" },
  { id: "equals", label: "equals" },
  { id: "not_equals", label: "not equals" },
  { id: "starts_with", label: "starts with" },
  { id: "exists", label: "exists" },
  { id: "missing", label: "missing" },
  { id: "greater_than", label: "greater than" },
  { id: "greater_or_equal", label: "at least" },
  { id: "less_than", label: "less than" }
];

const valueLessOperators = new Set<TraceQueryOperator>(["exists", "missing"]);
const numericFields = new Set<TraceQueryField>(["pid", "tid", "relativeTimeMs", "durationUs"]);
const numericOperators = new Set<TraceQueryOperator>(["greater_than", "greater_or_equal", "less_than"]);

export function operatorNeedsValue(operator: TraceQueryOperator): boolean {
  return !valueLessOperators.has(operator);
}

export function isNumericTraceQueryField(field: TraceQueryField): boolean {
  return numericFields.has(field);
}

export function makeTraceEventSearchText(event: TraceEvent): string {
  return [
    event.api,
    event.module,
    event.process,
    event.returnValue,
    event.error?.code ?? "",
    event.error?.message ?? "",
    event.tags.join(" "),
    event.arguments.map((argument) => [
      argument.type,
      argument.name,
      argument.preCallValue,
      argument.postCallValue,
      argument.rawValue,
      argument.decodedValue,
      argument.decodeStatus
    ].join(" ")).join(" ")
  ].join(" ").toLowerCase();
}

export function matchesFreeTextFilter(event: TraceEvent, filter: string): boolean {
  const normalized = filter.trim().toLowerCase();
  if (!normalized) {
    return true;
  }

  return makeTraceEventSearchText(event).includes(normalized);
}

function getStringValues(event: TraceEvent, field: TraceQueryField): string[] {
  switch (field) {
    case "api":
      return [event.api];
    case "module":
      return [event.module];
    case "process":
      return [event.process];
    case "pid":
      return [String(event.pid)];
    case "tid":
      return [String(event.tid)];
    case "relativeTimeMs":
      return [String(event.relativeTimeMs)];
    case "tag":
      return event.tags;
    case "returnValue":
      return [event.returnValue];
    case "error":
      return event.error ? [event.error.kind, event.error.code, event.error.message] : [];
    case "errorKind":
      return event.error ? [event.error.kind] : [];
    case "errorCode":
      return event.error ? [event.error.code] : [];
    case "errorMessage":
      return event.error ? [event.error.message] : [];
    case "argument":
      return event.arguments.flatMap((argument) => [
        argument.type,
        argument.name,
        argument.preCallValue,
        argument.postCallValue,
        argument.rawValue,
        argument.decodedValue
      ]);
    case "durationUs":
      return [String(event.durationUs)];
    case "decodeStatus":
      return event.arguments.map((argument) => argument.decodeStatus);
    default:
      return [];
  }
}

function getNumericValue(event: TraceEvent, field: TraceQueryField): number | null {
  switch (field) {
    case "pid":
      return event.pid;
    case "tid":
      return event.tid;
    case "relativeTimeMs":
      return event.relativeTimeMs;
    case "durationUs":
      return event.durationUs;
    default:
      return null;
  }
}

function validateClause(clause: TraceQueryClause): string | null {
  if (operatorNeedsValue(clause.operator) && !clause.value.trim()) {
    return "value required";
  }

  if (numericOperators.has(clause.operator) && !isNumericTraceQueryField(clause.field))
  {
    return "numeric operator requires pid, tid, time, or duration";
  }

  if (numericOperators.has(clause.operator) && !Number.isFinite(Number(clause.value)))
  {
    return "numeric value required";
  }

  return null;
}

function normalizeValue(value: string): string
{
  return value.trim().toLowerCase();
}

function identityClause(field: TraceQueryField, value: string): Omit<TraceQueryClause, "id">
{
  return { field, operator: value.trim() ? "equals" : "missing", value };
}

function matchClause(event: TraceEvent, clause: TraceQueryClause): boolean
{
  if (numericOperators.has(clause.operator))
  {
    const numericValue = getNumericValue(event, clause.field);
    const expectedValue = Number(clause.value);
    if (numericValue === null || !Number.isFinite(expectedValue))
    {
      return false;
    }
    if (clause.operator === "greater_or_equal")
    {
      return numericValue >= expectedValue;
    }
    return clause.operator === "greater_than" ? numericValue > expectedValue : numericValue < expectedValue;
  }

  const values = getStringValues(event, clause.field);
  if (clause.operator === "exists")
  {
    return values.some((value) => value.trim().length > 0);
  }

  if (clause.operator === "missing")
  {
    return values.every((value) => value.trim().length === 0);
  }

  const normalizedValue = normalizeValue(clause.value);
  const normalizedValues = values.map(normalizeValue);
  if (clause.operator === "contains") {
    return normalizedValues.some((value) => value.includes(normalizedValue));
  }

  if (clause.operator === "equals") {
    return normalizedValues.some((value) => value === normalizedValue);
  }

  if (clause.operator === "not_equals") {
    return normalizedValues.every((value) => value !== normalizedValue);
  }

  if (clause.operator === "starts_with") {
    return normalizedValues.some((value) => value.startsWith(normalizedValue));
  }

  return true;
}

export function compileTraceQuery(clauses: TraceQueryClause[], matchMode: TraceQueryMatchMode): CompiledTraceQuery {
  const invalidClauses: InvalidTraceQueryClause[] = [];
  const validClauses = clauses.filter((clause) => {
    const reason = validateClause(clause);
    if (reason) {
      invalidClauses.push({
        id: clause.id,
        reason
      });
      return false;
    }

    return true;
  });

  return {
    activeClauseCount: validClauses.length,
    invalidClauses,
    matches(event: TraceEvent): boolean {
      if (validClauses.length === 0) {
        return true;
      }

      if (matchMode === "any") {
        return validClauses.some((clause) => matchClause(event, clause));
      }

      return validClauses.every((clause) => matchClause(event, clause));
    }
  };
}

function sampleForEvent(event: TraceEvent): TraceIssueSample {
  return {
    eventId: event.eventId,
    module: event.module,
    api: event.api,
    message: event.error?.message ?? `${event.durationUs} us`
  };
}

function upsertIssueGroup(
  groups: Map<string, TraceIssueGroup>,
  group: Omit<TraceIssueGroup, "count" | "eventIds" | "samples">,
  event: TraceEvent
) {
  const current = groups.get(group.id);
  if (current) {
    current.count += 1;
    current.eventIds.push(event.eventId);
    if (current.samples.length < 3) {
      current.samples.push(sampleForEvent(event));
    }
    return;
  }

  groups.set(group.id, {
    ...group,
    count: 1,
    eventIds: [event.eventId],
    samples: [sampleForEvent(event)]
  });
}

export function buildTraceIssueGroups(events: TraceEvent[], durationThresholdUs: number): TraceIssueGroup[] {
  const groups = new Map<string, TraceIssueGroup>();
  const threshold = Number.isFinite(durationThresholdUs) ? Math.max(0, Math.trunc(durationThresholdUs)) : 0;

  for (const event of events) {
    if (event.error) {
      upsertIssueGroup(
        groups,
        {
          id: JSON.stringify(["error", event.error.kind, normalizeValue(event.error.code), normalizeValue(event.error.message)]),
          kind: "error",
          label: `${event.error.kind} ${event.error.code} ${event.error.message}`,
          detail: "Error domain, code and message",
          clauses: [
            identityClause("errorKind", event.error.kind),
            identityClause("errorCode", event.error.code),
            identityClause("errorMessage", event.error.message)
          ]
        },
        event
      );

      upsertIssueGroup(
        groups,
        {
          id: JSON.stringify(["module-api", normalizeValue(event.module), normalizeValue(event.api)]),
          kind: "module_api",
          label: `${event.module}!${event.api}`,
          detail: "Erroring module/API pair",
          clauses: [
            identityClause("module", event.module),
            identityClause("api", event.api),
            { field: "error", operator: "exists", value: "" }
          ]
        },
        event
      );
    }

    const failures = new Set<string>();
    for (const argument of event.arguments)
    {
      if (argument.decodeStatus !== "decoded" && argument.decodeStatus !== "not_captured" && !failures.has(argument.decodeStatus))
      {
        failures.add(argument.decodeStatus);
        upsertIssueGroup(
          groups,
          {
            id: `decode:${argument.decodeStatus}`,
            kind: "decode",
            label: argument.decodeStatus,
            detail: "Argument decode status",
            clauses: [
              { field: "decodeStatus", operator: "equals", value: argument.decodeStatus }
            ]
          },
          event
        );
      }
    }

    if (event.durationUs >= threshold && threshold > 0) {
      upsertIssueGroup(
        groups,
        {
          id: `duration:${threshold}:${normalizeValue(event.api)}`,
          kind: "duration",
          label: `${event.api} >= ${threshold} us`,
          detail: "High-duration API calls",
          clauses: [
            identityClause("api", event.api),
            { field: "durationUs", operator: "greater_or_equal", value: String(threshold) }
          ]
        },
        event
      );
    }
  }

  return Array.from(groups.values()).sort((left, right) => {
    if (right.count !== left.count) {
      return right.count - left.count;
    }

    return left.label.localeCompare(right.label);
  });
}
