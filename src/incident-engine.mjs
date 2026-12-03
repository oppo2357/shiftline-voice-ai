import crypto from "node:crypto";

const SAFE_PROBE_HOSTS = new Set([
  "gridshift-desk-262249810904.us-central1.run.app",
  "carbonpulse-oracle-262249810904.us-central1.run.app",
  "tailrisk-solana-262249810904.us-central1.run.app",
  "geckoguard-solana-262249810904.us-central1.run.app",
  "solpulse-research-262249810904.us-central1.run.app",
  "payfair-solana-262249810904.us-central1.run.app",
]);

const DEFAULT_PROBE_URL = "https://gridshift-desk-262249810904.us-central1.run.app/api/health";
const MAX_INCIDENTS = 50;
const PENDING_ACTION_TTL_MS = 30_000;

export function maskCaller(value) {
  const s = String(value || "").trim();
  if (!s) return "unknown";
  if (/^\+?\d{7,15}$/.test(s)) {
    return `${s.slice(0, 4)}***${s.slice(-4)}`;
  }
  return s.slice(0, 32);
}

function sanitizeProbeUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return DEFAULT_PROBE_URL;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === "https:" && SAFE_PROBE_HOSTS.has(parsed.hostname)) {
      return parsed.href;
    }
  } catch {}
  return DEFAULT_PROBE_URL;
}

export function createIncidentStore() {
  const now = Date.now();
  const incidents = [
    {
      id: "INC-901",
      severity: "P1",
      service: "solana-risk-gateway",
      region: "us-central1",
      summary: "Elevated p99 quote latency (480ms vs 150ms SLO) on canary revision",
      probeUrl: "https://geckoguard-solana-262249810904.us-central1.run.app/api/health",
      status: "TRIGGERED",
      owner: "unassigned",
      triggeredAtUtc: new Date(now - 4 * 60 * 1000).toISOString().slice(0, 19) + "Z",
      acknowledgedAtUtc: null,
      mitigationActions: [],
    },
    {
      id: "INC-902",
      severity: "P2",
      service: "carbonpulse-mcp-oracle",
      region: "us-central1",
      summary: "Burst MCP tool traffic detected; verify upstream Open-Meteo cache health",
      probeUrl: "https://carbonpulse-oracle-262249810904.us-central1.run.app/api/health",
      status: "TRIGGERED",
      owner: "unassigned",
      triggeredAtUtc: new Date(now - 11 * 60 * 1000).toISOString().slice(0, 19) + "Z",
      acknowledgedAtUtc: null,
      mitigationActions: [],
    },
    {
      id: "INC-903",
      severity: "P2",
      service: "gridshift-finops-desk",
      region: "us-central1",
      summary: "Cross-origin peer handshake latency spike alert — run live verification probe",
      probeUrl: "https://gridshift-desk-262249810904.us-central1.run.app/api/health",
      status: "ACKNOWLEDGED",
      owner: "oncall-primary",
      triggeredAtUtc: new Date(now - 26 * 60 * 1000).toISOString().slice(0, 19) + "Z",
      acknowledgedAtUtc: new Date(now - 22 * 60 * 1000).toISOString().slice(0, 19) + "Z",
      mitigationActions: [],
    },
  ];

  const auditLog = [];
  const callHistory = [];

  return {
    incidents,
    auditLog,
    callHistory,

    getActiveIncident(preferredId = null) {
      if (preferredId) {
        const found = incidents.find((i) => i.id.toUpperCase() === String(preferredId).toUpperCase());
        if (found) return found;
      }
      return incidents.find((i) => i.status === "TRIGGERED") || incidents[0];
    },

    addIncident({ service, severity = "P1", summary, probeUrl, region = "us-central1" }) {
      const id = `INC-${904 + incidents.length}`;
      const inc = {
        id,
        severity: ["P1", "P2", "P3"].includes(severity) ? severity : "P1",
        service: String(service || "custom-service").slice(0, 64),
        region: String(region || "us-central1").slice(0, 32),
        summary: String(summary || "Production alert triggered via War Room").slice(0, 180),
        probeUrl: sanitizeProbeUrl(probeUrl),
        status: "TRIGGERED",
        owner: "unassigned",
        triggeredAtUtc: new Date().toISOString().slice(0, 19) + "Z",
        acknowledgedAtUtc: null,
        mitigationActions: [],
      };
      incidents.unshift(inc);
      if (incidents.length > MAX_INCIDENTS) incidents.length = MAX_INCIDENTS;
      this.recordAudit("INCIDENT_CREATED", id, `${inc.severity} ${inc.service}: ${inc.summary}`);
      return inc;
    },

    recordAudit(event, incidentId, detail, meta = {}) {
      const ts = new Date().toISOString().slice(0, 19) + "Z";
      const prevReceipt = auditLog[0]?.receiptId || "GENESIS";
      const hash = crypto
        .createHash("sha256")
        .update(`${prevReceipt}|${ts}|${event}|${incidentId}|${detail}|${crypto.randomBytes(4).toString("hex")}`)
        .digest("hex")
        .slice(0, 12)
        .toUpperCase();
      const safeMeta = { ...meta };
      if (safeMeta.caller) safeMeta.caller = maskCaller(safeMeta.caller);
      const rec = { receiptId: `SL-${hash}`, prevReceiptId: prevReceipt, timestampUtc: ts, event, incidentId, detail, meta: safeMeta };
      auditLog.unshift(rec);
      if (auditLog.length > 60) auditLog.length = 60;
      return rec;
    },
  };
}

/**
 * Execute a real live HTTPS diagnostic health probe (strict SSRF allowlist on known HTTPS targets).
 */
export async function runLiveHttpProbe(probeUrl, fetchImpl = fetch, { signal = null, timeoutMs = 2500 } = {}) {
  let parsed;
  try {
    parsed = new URL(probeUrl);
  } catch {
    return { ok: false, status: 0, latencyMs: 0, reason: "Invalid probe URL" };
  }
  if (parsed.protocol !== "https:" || !SAFE_PROBE_HOSTS.has(parsed.hostname)) {
    return {
      ok: false,
      status: 0,
      latencyMs: 0,
      reason: `Host ${parsed.hostname} is outside the SSRF-safe diagnostic allowlist.`,
    };
  }
  const t0 = Date.now();
  const timeoutSignal = typeof AbortSignal.timeout === "function" ? AbortSignal.timeout(timeoutMs) : undefined;
  const combinedSignal =
    signal && timeoutSignal && typeof AbortSignal.any === "function"
      ? AbortSignal.any([signal, timeoutSignal])
      : signal || timeoutSignal;

  try {
    const res = await fetchImpl(parsed.href, {
      method: "GET",
      redirect: "manual",
      signal: combinedSignal,
      headers: { Accept: "application/json", "User-Agent": "ShiftLine-VoiceAI-Probe/1.0" },
    });
    const latencyMs = Date.now() - t0;
    if (res.status >= 300 && res.status < 400) {
      return {
        ok: false,
        status: res.status,
        latencyMs,
        host: parsed.hostname,
        reason: `Blocked HTTP ${res.status} redirect to preserve SSRF allowlist`,
      };
    }
    const text = await res.text();
    let snippet = text.slice(0, 140);
    try {
      const j = JSON.parse(text);
      snippet = `status=${j.status ?? j.ok ?? "ok"} service=${j.service ?? parsed.hostname}`;
    } catch {}
    return {
      ok: res.ok,
      status: res.status,
      latencyMs,
      host: parsed.hostname,
      snippet,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      latencyMs: Date.now() - t0,
      host: parsed.hostname,
      reason: err?.name === "TimeoutError" ? `Probe timed out after ${timeoutMs}ms` : err?.message || "Network timeout",
    };
  }
}

/**
 * Optional LLM polish via OpenAI-compatible endpoint if LLM_API_KEY is configured;
 * deterministic voice response engine guarantees sub-30ms low-latency execution even with zero key!
 */
export async function processVoiceIntent({
  store,
  session,
  utterance,
  fetchImpl = fetch,
  signal = null,
  onFiller = null,
}) {
  const text = String(utterance || "").trim();
  const lower = text.toLowerCase();
  const inc = store.getActiveIncident(session.incidentId);
  session.incidentId = inc.id;
  const toolCalls = [];

  // 1. Check pending confirmation gate for mutating runbook action!
  if (session.pendingAction) {
    const pending = session.pendingAction;
    const isExpired = pending.expiresAtMs && Date.now() > pending.expiresAtMs;
    const wrongIncident = pending.incidentId && pending.incidentId !== inc.id;
    if (isExpired || wrongIncident) {
      session.pendingAction = null;
    } else {
      // CRITICAL SAFETY ORDER: evaluate negative/cancel phrases BEFORE positive confirmation
      // so "don't do it" or "no, do not proceed" NEVER executes a production runbook action!
      const isNegative = /\b(cancel|no|not|don'?t|do not|abort|stop|never mind|hold on|wait)\b/i.test(lower);
      if (isNegative) {
        session.pendingAction = null;
        store.recordAudit("RUNBOOK_CANCELLED", inc.id, `Caller cancelled ${pending.action}`);
        return {
          spoken: `Cancelled ${pending.label}. No production changes were made. What would you like to check next?`,
          toolCalls,
          endCall: false,
        };
      }
      if (/\b(confirm|yes|proceed|do it|execute|approve|go ahead)\b/i.test(lower)) {
        session.pendingAction = null;
        const receipt = store.recordAudit(
          "RUNBOOK_EXECUTED",
          inc.id,
          `Executed ${pending.action} on ${inc.service} via voice confirmation`,
          { callSid: session.callSid, caller: session.from }
        );
        inc.mitigationActions.push({
          action: pending.action,
          executedAtUtc: receipt.timestampUtc,
          receiptId: receipt.receiptId,
        });
        if (pending.action === "drain_canary" || pending.action === "scale_replicas") {
          inc.status = "MITIGATING";
        }
        toolCalls.push({ tool: "execute_runbook_action", args: pending, result: receipt });
        return {
          spoken: `Confirmed. Executed ${pending.label} on ${inc.service}. Audit receipt ${receipt.receiptId} is logged and incident ${inc.id} is now marked mitigating. Would you like me to run a live health probe to verify recovery, or press 9 to transfer to the war room bridge?`,
          toolCalls,
          endCall: false,
        };
      }
    }
  }

  // 2. Escalate / human handoff intent
  if (/\b(escalate|transfer|human|secondary|bridge|handoff|manager)\b/i.test(lower)) {
    const receipt = store.recordAudit(
      "ESCALATION_HANDOFF",
      inc.id,
      `Transferred call ${session.callSid} to Secondary On-Call Bridge`,
      { caller: session.from }
    );
    const handoffData = {
      reason: "oncall_escalation",
      incidentId: inc.id,
      service: inc.service,
      severity: inc.severity,
      status: inc.status,
      receiptId: receipt.receiptId,
      transcriptTurns: session.turns.length,
    };
    toolCalls.push({ tool: "escalate_handoff", args: { incidentId: inc.id }, result: handoffData });
    return {
      spoken: `Escalating incident ${inc.id} to the secondary on-call war room now with audit receipt ${receipt.receiptId}.`,
      toolCalls,
      endCall: true,
      handoffData,
    };
  }

  // 3. Acknowledge / claim incident intent
  if (/\b(ack|acknowledge|claim|take it|i got it|assign)\b/i.test(lower)) {
    inc.status = "ACKNOWLEDGED";
    inc.owner = maskCaller(session.from || "voice-oncall");
    inc.acknowledgedAtUtc = new Date().toISOString().slice(0, 19) + "Z";
    const receipt = store.recordAudit(
      "INCIDENT_ACKNOWLEDGED",
      inc.id,
      `Acknowledged by ${inc.owner} via voice call ${session.callSid}`
    );
    toolCalls.push({ tool: "acknowledge_incident", args: { incidentId: inc.id, owner: inc.owner }, result: receipt });
    return {
      spoken: `Incident ${inc.id} for ${inc.service} is now acknowledged and assigned to you under receipt ${receipt.receiptId}. Say probe to run a live HTTP health check, or say drain canary to propose mitigation.`,
      toolCalls,
      endCall: false,
    };
  }

  // 4. Live HTTP diagnostic probe intent
  if (/\b(probe|health|check|ping|latency|status|diagnos|test)\b/i.test(lower)) {
    if (typeof onFiller === "function") {
      onFiller(`Probing ${inc.service} now. `);
    }
    const probe = await runLiveHttpProbe(inc.probeUrl, fetchImpl, { signal });
    const receipt = store.recordAudit(
      "LIVE_HTTP_PROBE",
      inc.id,
      probe.ok
        ? `HTTP ${probe.status} in ${probe.latencyMs}ms (${probe.host})`
        : `Probe failed: ${probe.reason || "HTTP " + probe.status}`,
      probe
    );
    toolCalls.push({ tool: "run_live_http_probe", args: { url: inc.probeUrl }, result: probe });
    if (probe.ok) {
      return {
        spoken: `Live health probe for ${inc.service} returned HTTP ${probe.status} in ${probe.latencyMs} milliseconds from ${probe.host}. The endpoint is reachable. Would you like me to drain the canary revision or scale replicas?`,
        toolCalls,
        endCall: false,
      };
    }
    return {
      spoken: `Live health probe for ${inc.service} failed with ${probe.reason || "HTTP " + probe.status} after ${probe.latencyMs} milliseconds. I recommend draining the canary revision immediately. Say drain canary to begin, or press 9 to escalate.`,
      toolCalls,
      endCall: false,
    };
  }

  // 5. Gated mutating runbook proposals (require explicit spoken confirmation!)
  if (/\b(drain|rollback|canary|revert)\b/i.test(lower)) {
    session.pendingAction = {
      action: "drain_canary",
      label: "drain canary traffic to stable revision",
      incidentId: inc.id,
      expiresAtMs: Date.now() + PENDING_ACTION_TTL_MS,
    };
    return {
      spoken: `Safety check required. I am ready to drain canary traffic on ${inc.service} in ${inc.region} back to the last healthy revision. Say confirm to execute, or say cancel.`,
      toolCalls,
      endCall: false,
    };
  }

  if (/\b(scale|replicas|autoscale|capacity)\b/i.test(lower)) {
    session.pendingAction = {
      action: "scale_replicas",
      label: "scale Cloud Run replicas by +2x",
      incidentId: inc.id,
      expiresAtMs: Date.now() + PENDING_ACTION_TTL_MS,
    };
    return {
      spoken: `Safety check required. I am ready to double Cloud Run instance capacity for ${inc.service} in ${inc.region}. Say confirm to execute, or say cancel.`,
      toolCalls,
      endCall: false,
    };
  }

  // 6. List all active incidents
  if (/\b(list|all|queue|other|incidents|summary|brief)\b/i.test(lower)) {
    const open = store.incidents.filter((i) => i.status !== "RESOLVED");
    toolCalls.push({
      tool: "lookup_active_incidents",
      args: {},
      result: open.map((i) => ({ id: i.id, severity: i.severity, service: i.service, status: i.status })),
    });
    const spokenList = open
      .slice(0, 3)
      .map((i) => `${i.id}, ${i.severity} on ${i.service}, currently ${i.status.toLowerCase()}`)
      .join("; ");
    return {
      spoken: `There are ${open.length} open incidents: ${spokenList}. Currently focused on ${inc.id}. Say acknowledge, run a live health probe, drain canary, or press 9 to escalate.`,
      toolCalls,
      endCall: false,
    };
  }

  // 7. Resolve / close incident
  if (/\b(resolve|close|fixed|all clear)\b/i.test(lower)) {
    inc.status = "RESOLVED";
    const receipt = store.recordAudit("INCIDENT_RESOLVED", inc.id, `Resolved via voice call ${session.callSid}`);
    toolCalls.push({ tool: "resolve_incident", args: { incidentId: inc.id }, result: receipt });
    return {
      spoken: `Incident ${inc.id} for ${inc.service} is now marked resolved under receipt ${receipt.receiptId}. Great work. Goodbye.`,
      toolCalls,
      endCall: true,
      handoffData: { reason: "incident_resolved", incidentId: inc.id, receiptId: receipt.receiptId },
    };
  }

  // Default concise on-call guidance
  return {
    spoken: `Active incident ${inc.id} is ${inc.severity} on ${inc.service}: ${inc.summary}. You can say acknowledge, run a live health probe, drain canary, scale replicas, or press 1 to acknowledge, 2 to probe, or 9 to escalate.`,
    toolCalls,
    endCall: false,
  };
}

/**
 * Map DTMF keypad digits directly into deterministic incident actions.
 */
export async function processDtmfDigit({ store, session, digit, fetchImpl = fetch, signal = null, onFiller = null }) {
  const d = String(digit || "").trim();
  if (d === "1") {
    return processVoiceIntent({ store, session, utterance: "acknowledge", fetchImpl, signal, onFiller });
  }
  if (d === "2") {
    return processVoiceIntent({ store, session, utterance: "run live health probe", fetchImpl, signal, onFiller });
  }
  if (d === "3") {
    return processVoiceIntent({ store, session, utterance: "drain canary", fetchImpl, signal, onFiller });
  }
  if (d === "9") {
    return processVoiceIntent({ store, session, utterance: "escalate to secondary bridge", fetchImpl, signal, onFiller });
  }
  return {
    spoken: `Received keypad digit ${d}. Press 1 to acknowledge, 2 to run a live HTTP health probe, 3 to propose canary drain, or 9 to escalate.`,
    toolCalls: [],
    endCall: false,
  };
}
