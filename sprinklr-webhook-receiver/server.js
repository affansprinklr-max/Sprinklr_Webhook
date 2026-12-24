const express = require('express');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// Pre-shared key you set when creating the webhook in Sprinklr (Settings > APIs & Integrations > Webhooks).
// Set this as an environment variable on Render, never hardcode it.
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || '';

// Optional: protect the /logs viewer with a simple key, e.g. /logs?key=something
const ADMIN_KEY = process.env.ADMIN_KEY || '';

// In-memory ring buffer of the last N events, just so you can see what Sprinklr is sending
// without digging through Render's log viewer. Resets on every deploy/restart - that's fine for testing.
const MAX_EVENTS = 100;
const recentEvents = [];
const processedIds = new Set();

function recordEvent(entry) {
  recentEvents.unshift(entry);
  if (recentEvents.length > MAX_EVENTS) recentEvents.pop();
}

function verifySignature(rawBody, signatureHeader) {
  if (!WEBHOOK_SECRET) return { checked: false, valid: null }; // no secret configured yet - skip check
  if (!signatureHeader) return { checked: true, valid: false };
  const hmac = crypto.createHmac('sha256', WEBHOOK_SECRET).update(rawBody).digest('hex');
  // Sprinklr's exact header format (prefix, encoding) isn't nailed down yet -
  // this checks both a bare hex digest and a "sha256=..." prefixed one.
  const candidates = [hmac, `sha256=${hmac}`];
  const valid = candidates.some(
    (c) => c.length === signatureHeader.length && crypto.timingSafeEqual(Buffer.from(c), Buffer.from(signatureHeader))
  );
  return { checked: true, valid };
}

app.get('/', (req, res) => {
  res.send('Sprinklr webhook receiver is up. POST events to /webhook, view them at /logs');
});

app.get('/logs', (req, res) => {
  if (ADMIN_KEY && req.query.key !== ADMIN_KEY) {
    return res.status(401).send('Missing or wrong ?key=');
  }
  res.json({ count: recentEvents.length, events: recentEvents });
});

// express.raw so we can verify the signature against the exact bytes Sprinklr sent.
app.post('/webhook', express.raw({ type: '*/*' }), (req, res) => {
  // Reply fast - Sprinklr retries if it doesn't get a 2xx quickly.
  res.sendStatus(200);

  const subscriptionIdHeader = req.get('subscription-id');
  const signatureHeader = req.get('x-hub-signature') || req.get('X-Hub-Signature');

  // Sprinklr's verification ping: empty body + subscription-id: TEST_ID. Nothing else to do.
  if (!req.body || req.body.length === 0 || subscriptionIdHeader === 'TEST_ID') {
    recordEvent({
      at: new Date().toISOString(),
      kind: 'verification_ping',
      subscriptionIdHeader: subscriptionIdHeader || null,
    });
    return;
  }

  const rawBody = req.body; // Buffer
  const { checked, valid } = verifySignature(rawBody, signatureHeader);

  let payload = null;
  try {
    payload = JSON.parse(rawBody.toString('utf8'));
  } catch (e) {
    recordEvent({
      at: new Date().toISOString(),
      kind: 'parse_error',
      error: e.message,
      rawPreview: rawBody.toString('utf8').slice(0, 300),
    });
    return;
  }

  // Dedupe - Sprinklr can fire the same event more than once (e.g. if you have more than one
  // subscription on the same callback, or on retry).
  const eventId = payload.id;
  const alreadySeen = eventId && processedIds.has(eventId);
  if (eventId) {
    processedIds.add(eventId);
    if (processedIds.size > 5000) processedIds.clear(); // simple cap so this doesn't grow forever
  }

  recordEvent({
    at: new Date().toISOString(),
    kind: 'event',
    type: payload.type || null,
    eventId: eventId || null,
    duplicate: !!alreadySeen,
    signature: { checked, valid },
    subscriptionId:
      payload.subscriptionDetails && payload.subscriptionDetails.subscriptionId
        ? payload.subscriptionDetails.subscriptionId
        : null,
    // Keep the fields you actually care about while testing; trim later once you know what you need.
    payload,
  });
});

app.listen(PORT, () => {
  console.log(`Sprinklr webhook receiver listening on port ${PORT}`);
});
