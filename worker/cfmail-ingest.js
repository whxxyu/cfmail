async function signPayload(secret, timestamp, bodyBytes) {
  const enc = new TextEncoder();
  const prefix = enc.encode(`${timestamp}.`);
  const signed = new Uint8Array(prefix.length + bodyBytes.byteLength);
  signed.set(prefix, 0);
  signed.set(new Uint8Array(bodyBytes), prefix.length);

  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, signed);
  const hex = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `sha256=${hex}`;
}

export default {
  async email(message, env, ctx) {
    const rawBuffer = await new Response(message.raw).arrayBuffer();
    const maxAttempts = 3;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const timestamp = Math.floor(Date.now() / 1000).toString();
      const signature = await signPayload(env.WEBHOOK_SECRET, timestamp, rawBuffer);

      try {
        const res = await fetch(env.WEBHOOK_URL, {
          method: "POST",
          headers: {
            "Content-Type": "message/rfc822",
            "X-Webhook-Timestamp": timestamp,
            "X-Webhook-Signature": signature,
            "X-Envelope-To": message.to || "",
            "X-Envelope-From": message.from || "",
          },
          body: rawBuffer,
        });

        if (res.ok) return;
        if (res.status === 404) {
          message.setReject("550 5.1.1 Address not found or expired");
          return;
        }
        if (res.status < 500 && res.status !== 429) {
          const text = await res.text().catch(() => "");
          console.error(`cfmail ingest rejected (${res.status}): ${text}`);
          message.setReject(`Upstream ingest rejected: ${res.status}`);
          return;
        }
      } catch (err) {
        console.error(`cfmail ingest attempt ${attempt} error:`, err);
      }

      if (attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, attempt * 1000));
      }
    }

    message.setReject("Upstream ingest temporarily unavailable");
  },
};
