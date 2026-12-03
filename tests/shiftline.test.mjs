import test from "node:test";
import assert from "node:assert/strict";
import WebSocket from "ws";
import {
  buildConversationRelayTwiml,
  computeTwilioSignature,
  verifyTwilioSignature,
} from "../src/twilio-security.mjs";
import { createShiftLineServer } from "../src/server.mjs";
import { createIncidentStore, processVoiceIntent, runLiveHttpProbe } from "../src/incident-engine.mjs";

test("Twilio X-Twilio-Signature HMAC-SHA1 verification passes valid and rejects tampered", () => {
  const token = "test-twilio-auth-token";
  const url = "https://example.run.app/twiml/inbound";
  const params = { CallSid: "CA123456", From: "+14155550100", To: "+14155550199" };
  const sig = computeTwilioSignature(token, url, params);
  assert.equal(verifyTwilioSignature(token, url, params, sig), true);
  assert.equal(verifyTwilioSignature(token, url, { ...params, From: "+19999999999" }, sig), false);
  assert.equal(verifyTwilioSignature(token, url, params, "bad-sig"), false);
});

test("ConversationRelay TwiML builder emits valid XML with escaped attributes", () => {
  const xml = buildConversationRelayTwiml({
    wsUrl: "wss://shiftline.example/ws/conversation-relay",
    welcomeGreeting: 'ShiftLine "P1" & Ready',
    parameters: { incidentId: "INC-901" },
  });
  assert.match(xml, /<ConversationRelay /);
  assert.match(xml, /dtmfDetection="true"/);
  assert.match(xml, /interruptible="true"/);
  assert.match(xml, /&quot;P1&quot; &amp; Ready/);
  assert.match(xml, /<Parameter name="incidentId" value="INC-901" \/>/);
});

test("Full Twilio ConversationRelay WebSocket E2E: setup -> live probe -> gated drain -> confirm -> interrupt -> DTMF escalate", async () => {
  const stubFetch = async () => ({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ status: "ok", service: "geckoguard-solana" }),
  });

  const { server, store } = createShiftLineServer({ fetchImpl: stubFetch });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const httpBase = `http://127.0.0.1:${port}`;
  const wsBase = `ws://127.0.0.1:${port}`;

  try {
    // 1. Health + TwiML webhook
    const health = await (await fetch(`${httpBase}/api/health`)).json();
    assert.equal(health.status, "ok");

    const twimlRes = await fetch(`${httpBase}/twiml/inbound`, { method: "POST" });
    assert.equal(twimlRes.status, 200);
    const twiml = await twimlRes.text();
    assert.match(twiml, /<ConversationRelay url="ws:\/\/127\.0\.0\.1:\d+\/ws\/conversation-relay"/);

    // 2. Connect to live ConversationRelay WebSocket
    const ws = new WebSocket(`${wsBase}/ws/conversation-relay`);
    await new Promise((r) => ws.once("open", r));

    const nextReply = () =>
      new Promise((resolve) => {
        let buf = "";
        const handler = (raw) => {
          const frame = JSON.parse(raw.toString("utf8"));
          if (frame.type === "text") {
            buf += frame.token || "";
            if (frame.last) {
              ws.off("message", handler);
              resolve({ text: buf.trim(), ended: false });
            }
          } else if (frame.type === "end") {
            ws.off("message", handler);
            resolve({ text: buf.trim(), ended: true, handoffData: JSON.parse(frame.handoffData) });
          }
        };
        ws.on("message", handler);
      });

    // Setup
    ws.send(JSON.stringify({ type: "setup", callSid: "CA-TEST-1", from: "+14155550101", customParameters: { incidentId: "INC-901" } }));
    await new Promise((r) => setTimeout(r, 30));

    // Turn 1: Live HTTP Probe
    let wait = nextReply();
    ws.send(JSON.stringify({ type: "prompt", voicePrompt: "Run a live health probe" }));
    let rep = await wait;
    assert.match(rep.text, /HTTP 200/);

    // Turn 2: Gated mutating action proposal (must ask for confirmation!)
    wait = nextReply();
    ws.send(JSON.stringify({ type: "prompt", voicePrompt: "Drain canary" }));
    rep = await wait;
    assert.match(rep.text, /Safety check required/i);
    assert.equal(store.getActiveIncident("INC-901").status, "TRIGGERED");

    // Turn 3: Spoken confirmation -> executes runbook & marks MITIGATING!
    wait = nextReply();
    ws.send(JSON.stringify({ type: "prompt", voicePrompt: "Confirm" }));
    rep = await wait;
    assert.match(rep.text, /Audit receipt SL-/);
    assert.equal(store.getActiveIncident("INC-901").status, "MITIGATING");

    // Turn 4: Barge-in interrupt
    ws.send(JSON.stringify({ type: "interrupt", utteranceUntilInterrupt: "Confirmed. Executed" }));
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(store.auditLog.some((a) => a.event === "BARGE_IN_INTERRUPT"));

    // Turn 5: DTMF 9 -> escalation + end frame with handoffData!
    const frames = [];
    const endPromise = new Promise((resolve) => {
      ws.on("message", (raw) => {
        const f = JSON.parse(raw.toString("utf8"));
        frames.push(f);
        if (f.type === "end") resolve(f);
      });
    });
    ws.send(JSON.stringify({ type: "dtmf", digit: "9" }));
    const endFrame = await endPromise;
    const handoff = JSON.parse(endFrame.handoffData);
    assert.equal(handoff.reason, "oncall_escalation");
    assert.equal(handoff.incidentId, "INC-901");
    assert.ok(handoff.receiptId.startsWith("SL-"));

    ws.close();
  } finally {
    server.close();
  }
});

test("Safety gate rejects negative confirmation ('No, don\\'t do it') without executing drain", async () => {
  const store = createIncidentStore();
  const session = {
    callSid: "CA-NEG-1",
    from: "+14155550199",
    incidentId: "INC-901",
    pendingAction: null,
    turns: [],
  };

  const prop = await processVoiceIntent({ store, session, utterance: "drain canary" });
  assert.match(prop.spoken, /Safety check required/i);
  assert.ok(session.pendingAction);

  const neg = await processVoiceIntent({ store, session, utterance: "No, don't do it" });
  assert.match(neg.spoken, /Cancelled/i);
  assert.equal(session.pendingAction, null);
  assert.equal(store.getActiveIncident("INC-901").status, "TRIGGERED");
  assert.equal(store.getActiveIncident("INC-901").mitigationActions.length, 0);
});

test("HTTP hardening: malformed URL returns 400, /twiml/handoff returns <Dial><Conference>, outbound enforces JSON + ADMIN_TOKEN", async () => {
  const { server } = createShiftLineServer({
    adminToken: "super-secret-admin-token",
    twilioAccountSid: "AC123",
    twilioAuthToken: "tok123",
    twilioPhoneNumber: "+14155550100",
    enforceTwilioSignature: false,
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const httpBase = `http://127.0.0.1:${port}`;

  try {
    // 1. Malformed URL must NOT crash server
    const badUrlRes = await fetch(`${httpBase}/%E0`);
    assert.equal(badUrlRes.status, 400);

    // 2. Real Twilio <Connect action> handoff returns <Dial><Conference>
    const handoffBody = new URLSearchParams({
      HandoffData: JSON.stringify({ reason: "oncall_escalation", incidentId: "INC-901" }),
    });
    const handoffRes = await fetch(`${httpBase}/twiml/handoff`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: handoffBody.toString(),
    });
    assert.equal(handoffRes.status, 200);
    const handoffXml = await handoffRes.text();
    assert.match(handoffXml, /<Dial>/);
    assert.match(handoffXml, /<Conference[^>]*>shiftline-war-room-INC-901<\/Conference>/);

    // 3. Outbound toll-fraud & CSRF protection
    const noJsonRes = await fetch(`${httpBase}/api/calls/outbound`, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify({ to: "+14155550199" }),
    });
    assert.equal(noJsonRes.status, 415);

    const noAuthRes = await fetch(`${httpBase}/api/calls/outbound`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ to: "+14155550199" }),
    });
    assert.equal(noAuthRes.status, 401);
  } finally {
    server.close();
  }
});

test("runLiveHttpProbe blocks 3xx redirects to preserve SSRF allowlist", async () => {
  const redirectFetch = async () => ({ status: 302, ok: false, text: async () => "" });
  const res = await runLiveHttpProbe(
    "https://geckoguard-solana-262249810904.us-central1.run.app/api/health",
    redirectFetch
  );
  assert.equal(res.ok, false);
  assert.match(res.reason, /redirect/i);
});
