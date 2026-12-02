# Devpost Submission Draft — Twilio Voice AI Hackathon (Track 1: The Voice AI Agent)

## Project Name
ShiftLine AI

## Tagline (<= 200 chars)
Real-time Twilio ConversationRelay on-call incident voice agent: runs live HTTPS health probes mid-call, enforces spoken runbook confirmation, handles barge-in & DTMF, and streams SHA-256 receipts.

## Track
Track 1: The Voice AI Agent

## Links
- **Live Hosted War Room & ConversationRelay WebSocket Console:** https://shiftline-voice-ai-262249810904.us-central1.run.app
- **Live Inbound TwiML Endpoint:** https://shiftline-voice-ai-262249810904.us-central1.run.app/twiml/inbound
- **Public GitHub Repository (MIT Licensed):** https://github.com/oppo2357/shiftline-voice-ai

## Built With
`twilio`, `twilio-conversation-relay`, `twiml`, `websockets`, `nodejs`, `javascript`, `google-cloud-run`, `html5`, `css3`

## Inspiration
When a P1 alert wakes an on-call engineer at 3:00 AM—or while commuting—staring at cramped mobile dashboards wastes critical minutes. Voice is the most natural hands-free interface for incident triage, *if* the voice agent can actually run real diagnostics mid-call, respect interruptions, fall back to keypad DTMF in noisy environments, and enforce strict confirmation before mutating production infrastructure.

## What It Does
**ShiftLine AI** is a real-time on-call incident triage and dispatch voice agent powered by **Twilio ConversationRelay** over native `wss://` WebSockets on Google Cloud Run:
- **Inbound & Outbound TwiML (`/twiml/inbound`, `/twiml/outbound`)**: Emits `<Connect><ConversationRelay>` XML with Deepgram transcription, Google Journey voice synthesis, `dtmfDetection="true"`, `interruptible="true"`, and constant-time `X-Twilio-Signature` HMAC-SHA1 webhook validation.
- **Mid-Call Live Diagnostics**: Asking *"Run a live health probe"* (or pressing DTMF `2`) triggers a real SSRF-allowlisted HTTPS health probe against live Cloud Run endpoints mid-conversation and speaks the measured HTTP status and millisecond latency.
- **Spoken-Confirmation Safety Gate**: Requesting a mutating runbook (*"Drain canary"* / *"Scale replicas"* / DTMF `3`) pauses for explicit spoken confirmation (*"Say confirm to execute, or cancel"*) before recording a SHA-256 audit receipt (`SL-...`) and transitioning the incident to `MITIGATING`.
- **Barge-In & Structured Escalation**: Handles ConversationRelay `interrupt` frames immediately by cancelling in-flight token streaming, and maps *"Escalate"* / DTMF `9` to a structured `{ type: "end", handoffData }` transfer payload for secondary on-call bridges.
- **Live NOC War Room Dashboard (`/ws/dashboard`)**: Streams every call turn, live HTTP probe result, SHA-256 audit receipt, and raw ConversationRelay wire frame in real time, and includes a built-in hosted WebSocket voice simulator so judges can test the exact relay protocol immediately alongside PSTN calling.

## Verification
- Automated E2E test suite (`npm test`) covering `X-Twilio-Signature` HMAC-SHA1 validation, TwiML XML escaping, and full live `/ws/conversation-relay` multi-turn sessions (`setup` → live probe → gated drain → confirm → barge-in `interrupt` → DTMF `9` `end` handoff).
- Deployed live on Google Cloud Run (`us-central1`) with native TLS WebSockets and green GitHub Actions CI.
