import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { WebSocketServer } from "ws";
import { buildConversationRelayTwiml, escapeXml, verifyTwilioSignature } from "./twilio-security.mjs";
import { createIncidentStore, maskCaller, processDtmfDigit, processVoiceIntent } from "./incident-engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "../public");
const PORT = Number(process.env.PORT || 8080);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};

function readBody(req, maxBytes = 500_000) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on("data", (c) => {
      if (settled) return;
      const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
      total += buf.length;
      if (total > maxBytes) {
        settled = true;
        req.destroy();
        reject(new Error("Body too large"));
        return;
      }
      chunks.push(buf);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(JSON.stringify(obj));
}

function getExternalOrigin(req, publicBaseUrl = "") {
  if (publicBaseUrl) {
    try {
      const parsed = new URL(publicBaseUrl);
      const proto = parsed.protocol.replace(":", "");
      return { proto, host: parsed.host, wsProto: proto === "https" ? "wss" : "ws" };
    } catch {}
  }
  const proto = String(req.headers["x-forwarded-proto"] || "http").split(",")[0].trim();
  const host = String(req.headers.host || `localhost:${PORT}`).split(",")[0].trim();
  return { proto, host, wsProto: proto === "https" ? "wss" : "ws" };
}

function constantTimeEquals(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length === 0 || ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function checkAdminAuth(req, adminToken) {
  if (!adminToken) return true;
  const authHeader = String(req.headers.authorization || "");
  const m = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!m) return false;
  return constantTimeEquals(m[1].trim(), adminToken);
}

function isJsonContentType(req) {
  const ct = String(req.headers["content-type"] || "").toLowerCase();
  return ct.startsWith("application/json");
}

function sanitizeActiveCall(call) {
  return {
    callSid: call.callSid,
    from: maskCaller(call.from),
    incidentId: call.incidentId,
    turns: call.turns.length,
    startedAtUtc: call.startedAtUtc,
  };
}

/**
 * Stream spoken reply in crisp sentence/word chunks using official Twilio ConversationRelay frames.
 */
function sendConversationRelayText(ws, fullText, isCancelled) {
  const words = String(fullText || "").split(" ");
  const chunkSize = 8;
  for (let i = 0; i < words.length; i += chunkSize) {
    if (isCancelled()) return;
    const isLast = i + chunkSize >= words.length;
    const token = words.slice(i, i + chunkSize).join(" ") + (isLast ? "" : " ");
    if (ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "text", token, last: isLast }));
    }
  }
}

export function createShiftLineServer({
  fetchImpl = fetch,
  twilioAccountSid = process.env.TWILIO_ACCOUNT_SID || "",
  twilioAuthToken = process.env.TWILIO_AUTH_TOKEN || "",
  twilioPhoneNumber = process.env.TWILIO_PHONE_NUMBER || "",
  publicBaseUrl = process.env.PUBLIC_BASE_URL || "",
  adminToken = process.env.ADMIN_TOKEN || "",
  enforceTwilioSignature = process.env.ENFORCE_TWILIO_SIGNATURE !== "false" && Boolean(process.env.TWILIO_AUTH_TOKEN),
} = {}) {
  const store = createIncidentStore();
  const dashboardClients = new Set();
  const activeCalls = new Map();

  function broadcastDashboard(type, data) {
    const msg = JSON.stringify({
      type,
      timestampUtc: new Date().toISOString().slice(11, 19) + "Z",
      data,
    });
    for (const client of dashboardClients) {
      if (client.readyState === 1) {
        client.send(msg);
      }
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const { proto, host, wsProto } = getExternalOrigin(req, publicBaseUrl);
      let reqUrl;
      let pathname;
      try {
        reqUrl = new URL(req.url || "/", `${proto}://${host}`);
        pathname = decodeURIComponent(reqUrl.pathname);
      } catch {
        return sendJson(res, 400, { ok: false, error: "Malformed request URL" });
      }

      if (pathname === "/api/health") {
        return sendJson(res, 200, {
          status: "ok",
          service: "shiftline-voice-ai",
          twilioProtocol: "Twilio ConversationRelay WebSocket + TwiML",
          twilioConfigured: Boolean(twilioAccountSid && twilioAuthToken && twilioPhoneNumber),
          activeIncidents: store.incidents.filter((i) => i.status !== "RESOLVED").length,
          activeCalls: activeCalls.size,
          wsConversationRelay: `${wsProto}://${host}/ws/conversation-relay`,
          timestampUtc: new Date().toISOString(),
        });
      }

      if (pathname === "/api/state") {
        return sendJson(res, 200, {
          twilioConfigured: Boolean(twilioAccountSid && twilioAuthToken && twilioPhoneNumber),
          twilioPhoneNumber: twilioPhoneNumber ? maskCaller(twilioPhoneNumber) : null,
          twimlInboundUrl: `${proto}://${host}/twiml/inbound`,
          twimlHandoffUrl: `${proto}://${host}/twiml/handoff`,
          wsConversationRelayUrl: `${wsProto}://${host}/ws/conversation-relay`,
          incidents: store.incidents,
          auditLog: store.auditLog,
          activeCalls: Array.from(activeCalls.values()).map(sanitizeActiveCall),
          callHistory: store.callHistory,
        });
      }

      if (pathname === "/api/incidents" && req.method === "POST") {
        if (!isJsonContentType(req)) {
          return sendJson(res, 415, { ok: false, error: "Content-Type must be application/json" });
        }
        if (!checkAdminAuth(req, adminToken)) {
          return sendJson(res, 401, { ok: false, error: "Unauthorized" });
        }
        const body = JSON.parse((await readBody(req)) || "{}");
        const inc = store.addIncident(body);
        broadcastDashboard("state_update", { incidents: store.incidents, auditLog: store.auditLog });
        return sendJson(res, 201, { ok: true, incident: inc });
      }

      if (pathname === "/twiml/inbound" || pathname === "/twiml/outbound") {
        const raw = req.method === "POST" ? await readBody(req) : "";
        const params = Object.fromEntries(new URLSearchParams(raw).entries());

        if (enforceTwilioSignature && twilioAuthToken && req.method === "POST") {
          const sig = req.headers["x-twilio-signature"];
          const ok = verifyTwilioSignature(twilioAuthToken, `${proto}://${host}${req.url}`, params, sig);
          if (!ok) {
            res.writeHead(403, { "Content-Type": "text/plain" });
            res.end("Invalid X-Twilio-Signature");
            return;
          }
        }

        const incidentId = reqUrl.searchParams.get("incidentId") || params.incidentId || "";
        const inc = store.getActiveIncident(incidentId);
        const welcomeGreeting =
          `ShiftLine AI On-Call Dispatch. Active ${inc.severity} incident ${inc.id} on ${inc.service}: ${inc.summary}. ` +
          `Say acknowledge, run a live health probe, drain canary, or press 1 to acknowledge, 2 to probe, or 9 to escalate.`;

        const xml = buildConversationRelayTwiml({
          wsUrl: `${wsProto}://${host}/ws/conversation-relay`,
          actionUrl: `${proto}://${host}/twiml/handoff`,
          welcomeGreeting,
          parameters: {
            incidentId: inc.id,
            service: inc.service,
            mode: pathname.includes("outbound") ? "outbound" : "inbound",
          },
        });

        res.writeHead(200, { "Content-Type": "text/xml; charset=utf-8" });
        res.end(xml);
        return;
      }

      if (pathname === "/twiml/handoff" && req.method === "POST") {
        const raw = await readBody(req);
        const params = Object.fromEntries(new URLSearchParams(raw).entries());

        if (enforceTwilioSignature && twilioAuthToken) {
          const sig = req.headers["x-twilio-signature"];
          const ok = verifyTwilioSignature(twilioAuthToken, `${proto}://${host}${req.url}`, params, sig);
          if (!ok) {
            res.writeHead(403, { "Content-Type": "text/plain" });
            res.end("Invalid X-Twilio-Signature");
            return;
          }
        }

        let handoff = {};
        try {
          handoff = JSON.parse(params.HandoffData || "{}");
        } catch {}

        const reason = String(handoff.reason || "session_complete");
        const incId = String(handoff.incidentId || "main").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 24) || "main";

        let xml;
        if (reason === "oncall_escalation") {
          xml = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            "<Response>",
            `  <Say>Connecting you to the secondary on-call war room bridge for incident ${escapeXml(incId)}.</Say>`,
            "  <Dial>",
            `    <Conference startConferenceOnEnter="true" endConferenceOnExit="false">shiftline-war-room-${escapeXml(incId)}</Conference>`,
            "  </Dial>",
            "</Response>",
          ].join("\n");
        } else {
          xml = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            "<Response>",
            `  <Say>ShiftLine triage complete for ${escapeXml(incId)}. Goodbye.</Say>`,
            "  <Hangup />",
            "</Response>",
          ].join("\n");
        }

        res.writeHead(200, { "Content-Type": "text/xml; charset=utf-8" });
        res.end(xml);
        return;
      }

      if (pathname === "/api/calls/outbound" && req.method === "POST") {
        if (!isJsonContentType(req)) {
          return sendJson(res, 415, { ok: false, error: "Content-Type must be application/json" });
        }
        if (adminToken && !checkAdminAuth(req, adminToken)) {
          return sendJson(res, 401, { ok: false, error: "Unauthorized" });
        }
        const body = JSON.parse((await readBody(req)) || "{}");
        const to = String(body.to || "").trim();
        const inc = store.getActiveIncident(body.incidentId);

        if (!twilioAccountSid || !twilioAuthToken || !twilioPhoneNumber) {
          return sendJson(res, 200, {
            ok: true,
            mode: "hosted_simulator",
            message:
              "Twilio PSTN credentials not set on server; launch the live ConversationRelay WebSocket Voice Simulator below to test the exact same WebSocket protocol.",
            incidentId: inc.id,
            wsUrl: `${wsProto}://${host}/ws/conversation-relay`,
          });
        }

        if (!adminToken) {
          return sendJson(res, 403, {
            ok: false,
            error: "ADMIN_TOKEN must be configured on server before enabling live PSTN outbound dialing",
          });
        }

        if (!/^\+[1-9]\d{6,14}$/.test(to)) {
          return sendJson(res, 400, { ok: false, error: "Phone number must be E.164 format, e.g. +14155550199" });
        }

        const auth = Buffer.from(`${twilioAccountSid}:${twilioAuthToken}`).toString("base64");
        const form = new URLSearchParams({
          To: to,
          From: twilioPhoneNumber,
          Url: `${proto}://${host}/twiml/outbound?incidentId=${encodeURIComponent(inc.id)}`,
        });
        const twRes = await fetchImpl(
          `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(twilioAccountSid)}/Calls.json`,
          {
            method: "POST",
            headers: {
              Authorization: `Basic ${auth}`,
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: form.toString(),
          }
        );
        const twJson = await twRes.json();
        if (!twRes.ok) {
          return sendJson(res, 502, { ok: false, error: twJson?.message || `Twilio HTTP ${twRes.status}` });
        }
        store.recordAudit("OUTBOUND_PSTN_CALL", inc.id, `Placed Twilio call ${twJson.sid} to ${maskCaller(to)}`);
        broadcastDashboard("state_update", { incidents: store.incidents, auditLog: store.auditLog });
        return sendJson(res, 200, { ok: true, mode: "twilio_pstn", callSid: twJson.sid, status: twJson.status });
      }

      // Static files (strict boundary check prevents sibling directory traversal)
      const safeRel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
      const target = path.resolve(PUBLIC_DIR, safeRel);
      const withinPublic = target === PUBLIC_DIR || target.startsWith(PUBLIC_DIR + path.sep);
      if (!withinPublic || !fs.existsSync(target) || fs.statSync(target).isDirectory()) {
        res.writeHead(404, { "Content-Type": "text/plain" });
        res.end("Not Found");
        return;
      }
      const ext = path.extname(target).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(target).pipe(res);
    } catch (err) {
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, error: err?.message || String(err) });
      }
    }
  });

  const wssRelay = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
  const wssDash = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });

  server.on("upgrade", (req, socket, head) => {
    let pathname = "";
    try {
      pathname = new URL(req.url || "/", "http://localhost").pathname;
    } catch {
      socket.destroy();
      return;
    }
    if (pathname === "/ws/conversation-relay") {
      wssRelay.handleUpgrade(req, socket, head, (ws) => wssRelay.emit("connection", ws, req));
    } else if (pathname === "/ws/dashboard") {
      wssDash.handleUpgrade(req, socket, head, (ws) => wssDash.emit("connection", ws, req));
    } else {
      socket.destroy();
    }
  });

  wssDash.on("connection", (ws) => {
    dashboardClients.add(ws);
    ws.send(
      JSON.stringify({
        type: "snapshot",
        data: {
          incidents: store.incidents,
          auditLog: store.auditLog,
          activeCalls: Array.from(activeCalls.values()).map(sanitizeActiveCall),
          callHistory: store.callHistory,
        },
      })
    );
    ws.on("close", () => dashboardClients.delete(ws));
  });

  wssRelay.on("connection", (ws) => {
    let session = {
      callSid: `CA-${Date.now().toString(36).toUpperCase()}`,
      from: "simulator-caller",
      to: twilioPhoneNumber || "+1-SHIFTLINE",
      incidentId: store.getActiveIncident().id,
      pendingAction: null,
      turns: [],
      startedAtUtc: new Date().toISOString().slice(0, 19) + "Z",
    };
    let turnGen = 0;
    let activeAbort = null;

    ws.on("message", async (rawBuf) => {
      let msg;
      try {
        msg = JSON.parse(rawBuf.toString("utf8"));
      } catch {
        return;
      }

      if (msg.type === "setup") {
        session.callSid = String(msg.callSid || session.callSid).slice(0, 64);
        session.from = String(msg.from || session.from).slice(0, 48);
        session.to = String(msg.to || session.to).slice(0, 48);
        const paramInc = msg.customParameters?.incidentId;
        session.incidentId = store.getActiveIncident(paramInc).id;
        activeCalls.set(session.callSid, session);
        store.recordAudit(
          "CALL_CONNECTED",
          session.incidentId,
          `ConversationRelay setup ${session.callSid} from ${maskCaller(session.from)}`,
          { caller: session.from }
        );
        broadcastDashboard("call_setup", {
          call: sanitizeActiveCall(session),
          incidents: store.incidents,
          auditLog: store.auditLog,
        });
        return;
      }

      if (msg.type === "interrupt") {
        turnGen += 1; // Cancel any in-flight tool or streaming tokens from prior turn
        if (activeAbort) {
          activeAbort.abort();
          activeAbort = null;
        }
        const interrupted = String(msg.utteranceUntilInterrupt || "").slice(0, 180);
        session.turns.push({ role: "system", text: `[BARGE-IN INTERRUPT] cut off at: "${interrupted}"` });
        store.recordAudit("BARGE_IN_INTERRUPT", session.incidentId, `Caller interrupted agent on ${session.callSid}`);
        broadcastDashboard("call_interrupt", { callSid: session.callSid, interrupted, auditLog: store.auditLog });
        return;
      }

      if (msg.type === "prompt" || msg.type === "dtmf") {
        const myGen = ++turnGen;
        if (activeAbort) activeAbort.abort();
        const controller = new AbortController();
        activeAbort = controller;

        const isPrompt = msg.type === "prompt";
        const inputLabel = isPrompt ? String(msg.voicePrompt || "") : `[DTMF ${msg.digit}]`;
        session.turns.push({ role: "caller", text: inputLabel });
        broadcastDashboard("call_turn", { callSid: session.callSid, role: "caller", text: inputLabel });

        const onFiller = (fillerToken) => {
          if (myGen !== turnGen || ws.readyState !== 1) return;
          ws.send(JSON.stringify({ type: "text", token: fillerToken, last: false }));
        };

        const outcome = isPrompt
          ? await processVoiceIntent({
              store,
              session,
              utterance: msg.voicePrompt,
              fetchImpl,
              signal: controller.signal,
              onFiller,
            })
          : await processDtmfDigit({
              store,
              session,
              digit: msg.digit,
              fetchImpl,
              signal: controller.signal,
              onFiller,
            });

        if (activeAbort === controller) activeAbort = null;
        if (myGen !== turnGen) return; // Interrupted while tool was executing!

        session.turns.push({ role: "agent", text: outcome.spoken, toolCalls: outcome.toolCalls });
        sendConversationRelayText(ws, outcome.spoken, () => myGen !== turnGen);

        broadcastDashboard("call_turn", {
          callSid: session.callSid,
          role: "agent",
          text: outcome.spoken,
          toolCalls: outcome.toolCalls,
          incidents: store.incidents,
          auditLog: store.auditLog,
        });

        if (outcome.endCall && ws.readyState === 1) {
          ws.send(JSON.stringify({ type: "end", handoffData: JSON.stringify(outcome.handoffData || {}) }));
        }
        return;
      }

      if (msg.type === "error") {
        store.recordAudit("RELAY_ERROR", session.incidentId, String(msg.description || "Unknown ConversationRelay error"));
        broadcastDashboard("state_update", { incidents: store.incidents, auditLog: store.auditLog });
      }
    });

    ws.on("close", () => {
      if (activeAbort) activeAbort.abort();
      activeCalls.delete(session.callSid);
      store.callHistory.unshift({
        callSid: session.callSid,
        incidentId: session.incidentId,
        from: maskCaller(session.from),
        turns: session.turns.length,
        endedAtUtc: new Date().toISOString().slice(0, 19) + "Z",
      });
      if (store.callHistory.length > 20) store.callHistory.length = 20;
      broadcastDashboard("call_closed", { callSid: session.callSid, callHistory: store.callHistory });
    });
  });

  return { server, store };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { server } = createShiftLineServer();
  server.listen(PORT, "0.0.0.0", () => {
    console.log(`ShiftLine AI listening on http://0.0.0.0:${PORT}`);
  });
}
