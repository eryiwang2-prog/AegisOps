export type WorkflowCaseStatus =
  | "queued"
  | "investigating"
  | "awaiting_chatops"
  | "awaiting_containment"
  | "contained"
  | "closed_authorized"
  | "auto_closed";
export type WorkflowSeverity = "critical" | "high" | "medium" | "low";

/**
 * Server-enforced case lifecycle. Self transitions are accepted for idempotent
 * snapshot saves; every other transition must be explicitly listed here.
 */
export const CASE_TRANSITIONS: Record<WorkflowCaseStatus, readonly WorkflowCaseStatus[]> = {
  queued: ["investigating", "awaiting_containment", "contained", "auto_closed"],
  investigating: ["queued", "awaiting_chatops", "awaiting_containment", "contained", "auto_closed"],
  awaiting_chatops: ["investigating", "awaiting_containment", "contained", "closed_authorized"],
  awaiting_containment: ["investigating", "awaiting_chatops", "contained"],
  contained: ["investigating", "awaiting_containment"],
  closed_authorized: ["investigating"],
  auto_closed: ["investigating"],
};

export function canTransitionCase(from: WorkflowCaseStatus, to: WorkflowCaseStatus) {
  return from === to || CASE_TRANSITIONS[from].includes(to);
}

export type SlaPolicy = {
  acknowledgeMinutes: number;
  investigateMinutes: number;
  resolveMinutes: number;
};

/** Default policy; production tenants may override it with stricter contracts. */
export const DEFAULT_SLA: Record<WorkflowSeverity, SlaPolicy> = {
  critical: { acknowledgeMinutes: 5, investigateMinutes: 15, resolveMinutes: 60 },
  high: { acknowledgeMinutes: 15, investigateMinutes: 30, resolveMinutes: 240 },
  medium: { acknowledgeMinutes: 60, investigateMinutes: 240, resolveMinutes: 1_440 },
  low: { acknowledgeMinutes: 240, investigateMinutes: 1_440, resolveMinutes: 4_320 },
};

export function slaDeadline(startedAt: string, minutes: number) {
  const start = Date.parse(startedAt);
  if (!Number.isFinite(start)) return null;
  return new Date(start + minutes * 60_000).toISOString();
}
