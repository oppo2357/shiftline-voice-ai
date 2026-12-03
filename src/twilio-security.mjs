import crypto from "node:crypto";

/**
 * Compute official Twilio X-Twilio-Signature (HMAC-SHA1 base64 over URL + sorted POST params).
 */
export function computeTwilioSignature(authToken, fullUrl, params = {}) {
  let data = String(fullUrl);
  const sortedKeys = Object.keys(params || {}).sort();
  for (const key of sortedKeys) {
    data += key + String(params[key] ?? "");
  }
  return crypto.createHmac("sha1", String(authToken)).update(data, "utf8").digest("base64");
}

/**
 * Constant-time verification of X-Twilio-Signature header.
 */
export function verifyTwilioSignature(authToken, fullUrl, params, headerSignature) {
  if (!authToken || !headerSignature) return false;
  const expected = computeTwilioSignature(authToken, fullUrl, params);
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(headerSignature), "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function escapeXml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

/**
 * Build official Twilio ConversationRelay TwiML response.
 */
export function buildConversationRelayTwiml({
  wsUrl,
  actionUrl = "",
  welcomeGreeting,
  language = "en-US",
  ttsProvider = "Google",
  voice = "en-US-Journey-F",
  transcriptionProvider = "Deepgram",
  parameters = {},
}) {
  const paramTags = Object.entries(parameters)
    .filter(([, v]) => v !== undefined && v !== null && String(v) !== "")
    .map(([k, v]) => `      <Parameter name="${escapeXml(k)}" value="${escapeXml(v)}" />`)
    .join("\n");

  const inner = paramTags ? `\n${paramTags}\n    ` : "";
  const connectOpen = actionUrl
    ? `  <Connect action="${escapeXml(actionUrl)}">`
    : "  <Connect>";

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    "<Response>",
    connectOpen,
    `    <ConversationRelay url="${escapeXml(wsUrl)}" welcomeGreeting="${escapeXml(welcomeGreeting)}" dtmfDetection="true" interruptible="true" language="${escapeXml(language)}" ttsProvider="${escapeXml(ttsProvider)}" voice="${escapeXml(voice)}" transcriptionProvider="${escapeXml(transcriptionProvider)}">${inner}</ConversationRelay>`,
    "  </Connect>",
    "</Response>",
  ].join("\n");
}
