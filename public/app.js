let selectedIncidentId = "INC-901";
let incidents = [];
let relayWs = null;
let currentAgentBuffer = "";
let wireLines = [];

function wsBase() {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}`;
}

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]
  ));
}

function logWire(dir, obj) {
  const ts = new Date().toISOString().slice(11, 19) + "Z";
  wireLines.unshift(`[${ts}] ${dir} ${JSON.stringify(obj)}`);
  wireLines = wireLines.slice(0, 40);
  const el = document.getElementById("wire-log");
  if (el) el.textContent = wireLines.join("\n");
}

function appendTranscript(role, text) {
  const box = document.getElementById("transcript-box");
  if (!box) return;
  if (box.querySelector("p.muted")) box.innerHTML = "";
  const div = document.createElement("div");
  div.className = role === "caller" ? "msg msg-caller" : role === "agent" ? "msg msg-agent" : "msg msg-sys";
  div.textContent = text;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

function speakIfEnabled(text) {
  const chk = document.getElementById("chk-tts");
  if (!chk?.checked || typeof window.speechSynthesis === "undefined") return;
  window.speechSynthesis.cancel();
  const u = new SpeechSynthesisUtterance(text);
  u.rate = 1.05;
  window.speechSynthesis.speak(u);
}

function renderIncidents(list) {
  incidents = list || [];
  const box = document.getElementById("incident-list");
  if (!box) return;
  box.innerHTML = "";
  for (const inc of incidents) {
    const div = document.createElement("div");
    div.className = `inc-card ${inc.id === selectedIncidentId ? "selected" : ""}`;
    const sevClass = inc.severity === "P1" ? "pill-p1" : "pill-p2";
    const stClass = inc.status === "RESOLVED" || inc.status === "MITIGATING" ? "pill-ok" : "pill-neutral";
    div.innerHTML = `
      <div>
        <div class="inc-title">
          <span class="pill ${sevClass}">${esc(inc.severity)}</span> ${esc(inc.id)} · ${esc(inc.service)}
        </div>
        <div class="inc-meta">${esc(inc.summary)}</div>
      </div>
      <div style="text-align:right;white-space:nowrap;">
        <span class="pill ${stClass}">${esc(inc.status)}</span><br>
        <span class="inc-meta">${esc(inc.owner)}</span>
      </div>
    `;
    div.onclick = () => {
      selectedIncidentId = inc.id;
      renderIncidents(incidents);
    };
    box.appendChild(div);
  }
}

function renderAudit(items) {
  const box = document.getElementById("audit-list");
  if (!box) return;
  if (!items?.length) {
    box.innerHTML = `<p class="muted">No audit receipts yet. Start a live relay call to execute tools.</p>`;
    return;
  }
  box.innerHTML = items
    .map(
      (a) => `
      <div class="audit-item">
        <div class="audit-top">
          <span><strong>${esc(a.event)}</strong> · ${esc(a.incidentId)}</span>
          <span>${esc(a.receiptId)} · ${esc(String(a.timestampUtc || "").slice(11))}</span>
        </div>
        <div>${esc(a.detail)}</div>
      </div>
    `
    )
    .join("");
}

function setCallActive(active) {
  document.getElementById("btn-start-call").classList.toggle("hidden", active);
  document.getElementById("btn-end-call").classList.toggle("hidden", !active);
  document.getElementById("voice-text").disabled = !active;
  document.getElementById("btn-send-voice").disabled = !active;
  document.getElementById("btn-interrupt").disabled = !active;
  document.getElementById("btn-mic").disabled = !active;
  document.querySelectorAll(".dtmf-btn").forEach((b) => (b.disabled = !active));
}

function startRelayCall() {
  if (relayWs) relayWs.close();
  document.getElementById("transcript-box").innerHTML = "";
  const url = `${wsBase()}/ws/conversation-relay`;
  relayWs = new WebSocket(url);

  relayWs.onopen = async () => {
    setCallActive(true);
    const callSid = `CA-SIM-${Date.now().toString(36).toUpperCase()}`;
    const setupFrame = {
      type: "setup",
      callSid,
      from: "+1-ONCALL-SIM",
      to: "+1-SHIFTLINE",
      customParameters: { incidentId: selectedIncidentId },
    };
    relayWs.send(JSON.stringify(setupFrame));
    logWire("OUT ->", setupFrame);

    // Fetch live TwiML greeting just like Twilio ConversationRelay does on answer
    try {
      const twRes = await fetch(`/twiml/inbound?incidentId=${encodeURIComponent(selectedIncidentId)}`);
      const xml = await twRes.text();
      const m = xml.match(/welcomeGreeting="([^"]+)"/);
      if (m) {
        const greet = m[1].replaceAll("&quot;", '"').replaceAll("&amp;", "&");
        appendTranscript("agent", greet);
        speakIfEnabled(greet);
      }
    } catch {}
  };

  relayWs.onmessage = (ev) => {
    const frame = JSON.parse(ev.data);
    logWire("<- IN ", frame);
    if (frame.type === "text") {
      currentAgentBuffer += frame.token || "";
      if (frame.last) {
        appendTranscript("agent", currentAgentBuffer.trim());
        speakIfEnabled(currentAgentBuffer.trim());
        currentAgentBuffer = "";
      }
    } else if (frame.type === "end") {
      appendTranscript("sys", `[CALL ENDED / HANDOFF] ${frame.handoffData || "{}"}`);
      relayWs?.close();
    }
  };

  relayWs.onclose = () => {
    setCallActive(false);
    relayWs = null;
    currentAgentBuffer = "";
  };
}

function sendPrompt(text) {
  if (!relayWs || relayWs.readyState !== 1) return;
  const clean = String(text || "").trim();
  if (!clean) return;
  appendTranscript("caller", clean);
  const frame = { type: "prompt", voicePrompt: clean, lang: "en-US", last: true };
  relayWs.send(JSON.stringify(frame));
  logWire("OUT ->", frame);
}

function sendDtmf(digit) {
  if (!relayWs || relayWs.readyState !== 1) return;
  appendTranscript("caller", `[DTMF ${digit}]`);
  const frame = { type: "dtmf", digit: String(digit) };
  relayWs.send(JSON.stringify(frame));
  logWire("OUT ->", frame);
}

function sendInterrupt() {
  if (!relayWs || relayWs.readyState !== 1) return;
  if (typeof window.speechSynthesis !== "undefined") window.speechSynthesis.cancel();
  const frame = { type: "interrupt", utteranceUntilInterrupt: currentAgentBuffer || "Active incident..." };
  relayWs.send(JSON.stringify(frame));
  logWire("OUT ->", frame);
  appendTranscript("sys", "[BARGE-IN INTERRUPT SENT]");
  currentAgentBuffer = "";
}

function connectDashboardWs() {
  const badge = document.getElementById("badge-ws");
  const ws = new WebSocket(`${wsBase()}/ws/dashboard`);
  ws.onopen = () => {
    badge.textContent = "War Room WS: Live";
    badge.className = "pill pill-ok";
  };
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.data?.incidents) renderIncidents(msg.data.incidents);
    if (msg.data?.auditLog) renderAudit(msg.data.auditLog);
  };
  ws.onclose = () => {
    badge.textContent = "War Room WS: Reconnecting…";
    badge.className = "pill pill-neutral";
    setTimeout(connectDashboardWs, 2500);
  };
}

async function init() {
  const res = await fetch("/api/state");
  const state = await res.json();
  document.getElementById("ep-twiml").textContent = state.twimlInboundUrl;
  document.getElementById("ep-ws").textContent = state.wsConversationRelayUrl;
  document.getElementById("ep-pstn").textContent = state.twilioConfigured
    ? `Live PSTN (${state.twilioPhoneNumber})`
    : "Hosted ConversationRelay WebSocket Simulator (ready for Twilio SID)";
  renderIncidents(state.incidents);
  renderAudit(state.auditLog);
  connectDashboardWs();

  document.getElementById("btn-start-call").onclick = startRelayCall;
  document.getElementById("btn-end-call").onclick = () => relayWs?.close();
  document.getElementById("btn-interrupt").onclick = sendInterrupt;

  document.getElementById("voice-form").onsubmit = (e) => {
    e.preventDefault();
    const inp = document.getElementById("voice-text");
    sendPrompt(inp.value);
    inp.value = "";
  };

  document.querySelectorAll(".chip[data-say]").forEach((btn) => {
    btn.onclick = () => {
      if (!relayWs || relayWs.readyState !== 1) {
        startRelayCall();
        setTimeout(() => sendPrompt(btn.dataset.say), 450);
      } else {
        sendPrompt(btn.dataset.say);
      }
    };
  });

  document.querySelectorAll(".dtmf-btn").forEach((btn) => {
    btn.onclick = () => sendDtmf(btn.dataset.dtmf);
  });

  // Optional browser speech recognition mic input
  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  document.getElementById("btn-mic").onclick = () => {
    if (!SpeechRec) {
      appendTranscript("sys", "Browser SpeechRecognition unavailable; type or click a voice prompt chip.");
      return;
    }
    const rec = new SpeechRec();
    rec.lang = "en-US";
    rec.onresult = (e) => {
      const said = e.results[0]?.[0]?.transcript;
      if (said) sendPrompt(said);
    };
    rec.start();
  };
}

window.addEventListener("DOMContentLoaded", init);
