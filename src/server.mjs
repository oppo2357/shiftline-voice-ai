import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WebSocketServer } from "ws";
import { buildConversationRelayTwiml, verifyTwilioSignature } from "./twilio-security.mjs";
import { createIncidentStore, processDtmfDigit, processVoiceIntent } from "./incident-engine.mjs";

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

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (c) => {
      raw += c;
      if (raw.length > 500_000) reject(new Error("Body too large"));
    });
    req.on("end", () => resolve(raw));
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
  });
  res.end(JSON.stringify(obj));
}

function getExternalOrigin(req) {
  const proto = String(req.headers["x-forwarded-proto"] || "http").split(",")[0].trim();
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || `localhost:${PORT}`).split(",")[0].trim();
  return { proto, host, wsProto: proto === "https" ? "wss" : "ws" };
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
  enforceTwilioSignature = Boolean(process.env.ENFORCE_TWILIO_SIGNATURE === "true"),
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
    const { proto, host, wsProto } = getExternalOrigin(req);
    const reqUrl = new URL(req.url || "/", `${proto}://${host}`);
    const pathname = decodeURIComponent(reqUrl.pathname);

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, X-Twilio-Signature",
      });
      res.end();
      return;
    }

    try {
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
          twilioPhoneNumber: twilioPhoneNumber || null,
          twimlInboundUrl: `${proto}://${host}/twiml/inbound`,
          wsConversationRelayUrl: `${wsProto}://${host}/ws/conversation-relay`,
          incidents: store.incidents,
          auditLog: store.auditLog,
          activeCalls: Array.from(activeCalls.values()),
          callHistory: store.callHistory,
        });
      }

      if (pathname === "/api/incidents" && req.method === "POST") {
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

      if (pathname === "/api/calls/outbound" && req.method === "POST") {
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
        store.recordAudit("OUTBOUND_PSTN_CALL", inc.id, `Placed Twilio call ${twJson.sid} to ${to}`);
        broadcastDashboard("state_update", { incidents: store.incidents, auditLog: store.auditLog });
        return sendJson(res, 200, { ok: true, mode: "twilio_pstn", callSid: twJson.sid, status: twJson.status });
      }

      // Static files
      const safeRel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
      const target = path.resolve(PUBLIC_DIR, safeRel);
      if (!target.startsWith(PUBLIC_DIR) || !fs.existsSync(target) || fs.statSync(target).isDirectory()) {
        res.writeHead(404, { "Content-Type": "text/plain" });
        res.end("Not Found");
        return;
      }
      const ext = path.extname(target).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(target).pipe(res);
    } catch (err) {
      sendJson(res, 500, { ok: false, error: err?.message || String(err) });
    }
  });

  const wssRelay = new WebSocketServer({ noServer: true });
  const wssDash = new WebSocketServer({ noServer: true });

  server.on("upgrade", (req, socket, head) => {
    const pathname = new URL(req.url || "/", "http://localhost").pathname;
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
          activeCalls: Array.from(activeCalls.values()),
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

    ws.on("message", async (rawBuf) => {
      let msg;
      try {
        msg = JSON.parse(rawBuf.toString("utf8"));
      } catch {
        return;
      }

      if (msg.type === "setup") {
        session.callSid = msg.callSid || session.callSid;
        session.from = msg.from || session.from;
        session.to = msg.to || session.to;
        const paramInc = msg.customParameters?.incidentId;
        session.incidentId = store.getActiveIncident(paramInc).id;
        activeCalls.set(session.callSid, session);
        store.recordAudit("CALL_CONNECTED", session.incidentId, `ConversationRelay setup ${session.callSid} from ${session.from}`);
        broadcastDashboard("call_setup", { call: session, incidents: store.incidents, auditLog: store.auditLog });
        return;
      }

      if (msg.type === "interrupt") {
        turnGen += 1; // Cancel any streaming tokens from prior turn
        const interrupted = String(msg.utteranceUntilInterrupt || "");
        session.turns.push({ role: "system", text: `[BARGE-IN INTERRUPT] cut off at: "${interrupted}"` });
        store.recordAudit("BARGE_IN_INTERRUPT", session.incidentId, `Caller interrupted agent on ${session.callSid}`);
        broadcastDashboard("call_interrupt", { callSid: session.callSid, interrupted, auditLog: store.auditLog });
        return;
      }

      if (msg.type === "prompt" || msg.type === "dtmf") {
        const myGen = ++turnGen;
        const isPrompt = msg.type === "prompt";
        const inputLabel = isPrompt ? String(msg.voicePrompt || "") : `[DTMF ${msg.digit}]`;
        session.turns.push({ role: "caller", text: inputLabel });
        broadcastDashboard("call_turn", { callSid: session.callSid, role: "caller", text: inputLabel });

        const outcome = isPrompt
          ? await processVoiceIntent({ store, session, utterance: msg.voicePrompt, fetchImpl })
          : await processDtmfDigit({ store, session, digit: msg.digit, fetchImpl });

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
      activeCalls.delete(session.callSid);
      store.callHistory.unshift({
        callSid: session.callSid,
        incidentId: session.incidentId,
        from: session.from,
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
