# ShiftLine AI — Twilio ConversationRelay On-Call Incident Voice Agent

**License:** MIT (see [LICENSE](./LICENSE))  
**Live Deployment (Google Cloud Run with native `wss://` WebSockets):** https://shiftline-voice-ai-262249810904.us-central1.run.app  
**Live Inbound TwiML Webhook:** `POST https://shiftline-voice-ai-262249810904.us-central1.run.app/twiml/inbound`  
**Live ConversationRelay WebSocket:** `wss://shiftline-voice-ai-262249810904.us-central1.run.app/ws/conversation-relay`

**ShiftLine AI** is a real-time Voice AI Agent built for **Twilio ConversationRelay** (`<Connect><ConversationRelay>`). When production incidents page on-call engineers at 3:00 AM, ShiftLine AI handles inbound or outbound voice calls with low-latency streaming replies, **caller barge-in interruption handling**, **DTMF keypad fallbacks**, **real live HTTPS health probes mid-call**, **spoken-confirmation safety gates for mutating runbooks**, and a **real-time WebSocket War Room dashboard** backed by SHA-256 audit receipts.

---

## Architecture

```text
Caller (PSTN / Browser Simulator)
   │
   ▼  POST /twiml/inbound (X-Twilio-Signature HMAC-SHA1 verified)
Twilio <Connect><ConversationRelay url="wss://.../ws/conversation-relay" dtmfDetection="true" interruptible="true" />
   │
   ▼  Bi-directional WebSocket JSON frames (setup / prompt / dtmf / interrupt / text / end)
ShiftLine AI Engine (Node 24 + ws on Google Cloud Run)
   ├── Real Live HTTPS Diagnostic Probes (SSRF-allowlisted /api/health timing & status)
   ├── Spoken-Confirmation Safety Gate (drain_canary, scale_replicas -> requires "confirm")
   ├── Structured Escalation Handoff (DTMF 9 / "escalate" -> ConversationRelay `end` + handoffData)
   └── Live War Room Broadcast (/ws/dashboard -> real-time transcript, SHA-256 receipts & wire inspector)
```

## Key Twilio ConversationRelay Features Implemented
- **TwiML Webhook (`/twiml/inbound` & `/twiml/outbound`)**: Emits strict `<ConversationRelay>` TwiML with Deepgram STT, Google Journey TTS, `dtmfDetection="true"`, `interruptible="true"`, and custom `<Parameter>` context binding.
- **Twilio Security (`src/twilio-security.mjs`)**: Constant-time `X-Twilio-Signature` HMAC-SHA1 verification (`crypto.timingSafeEqual`).
- **Real-Time Protocol Engine (`/ws/conversation-relay`)**:
  - `setup`: Initializes call session bound to active incident context.
  - `prompt`: Executes live HTTP probes or runbook triage and streams chunked `{ type: "text", token, last }` frames.
  - `interrupt`: Cancels in-flight generation immediately on caller barge-in and logs the interrupted utterance.
  - `dtmf`: Maps keypad `1` (Acknowledge), `2` (Live HTTP Probe), `3` (Propose Canary Drain), and `9` (Escalate + `handoffData`).
  - `end`: Emits structured JSON `handoffData` for clean transfer to a secondary on-call bridge.
- **Hosted Live Simulator**: Anyone can test the exact `/ws/conversation-relay` WebSocket protocol directly in the War Room UI with real live HTTPS probes, DTMF keypad, barge-in button, optional browser microphone/TTS, and live wire-frame inspector.

## Connecting a Live Twilio Phone Number

1. Point your Twilio Phone Number's **Voice Configuration → A call comes in** webhook (`HTTP POST`) to:
   `https://shiftline-voice-ai-262249810904.us-central1.run.app/twiml/inbound`
2. *(Optional for outbound PSTN calls & strict webhook signature enforcement)* Set environment variables on Cloud Run:
   ```bash
   gcloud run services update shiftline-voice-ai --region us-central1 \
     --update-env-vars "TWILIO_ACCOUNT_SID=AC...,TWILIO_AUTH_TOKEN=...,TWILIO_PHONE_NUMBER=+1...,ENFORCE_TWILIO_SIGNATURE=true"
   ```

## Local Run & Verification

```bash
npm ci
npm test   # HMAC-SHA1 signature, TwiML XML, full WebSocket E2E (setup/probe/drain/confirm/interrupt/DTMF)
npm start
```
