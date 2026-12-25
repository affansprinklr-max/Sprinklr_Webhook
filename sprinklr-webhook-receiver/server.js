const express = require('express');
const crypto = require('crypto');
const https = require('https');
const { URL } = require('url');

const app = express();
const PORT = process.env.PORT || 3000;

// Pre-shared key you set when creating the webhook in Sprinklr (Settings > APIs & Integrations > Webhooks).
// Set this as an environment variable on Render, never hardcode it.
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || '';

// Optional: protect the /logs viewer with a simple key, e.g. /logs?key=something
const ADMIN_KEY = process.env.ADMIN_KEY || '';

// --- Sprinklr Case API (bot reply-back) config ---------------------------
// Set all of these as Render env vars. Get them from your API Application
// on developer.sprinklr.com:
//   SPRINKLR_BASE_URL      - the API base host shown on your App page
//                            (e.g. https://prod2.sprinklr.com) - confirm the
//                            exact value from the portal, don't guess it.
//   SPRINKLR_API_KEY       - "API Key" (used as OAuth client id)
//   SPRINKLR_API_SECRET    - "Secret" (used as OAuth client secret)
//   SPRINKLR_ACCESS_TOKEN  - access token you already generated in the portal
//   SPRINKLR_REFRESH_TOKEN - refresh token you already generated in the portal
//   BOT_REPLY_TEXT         - optional, canned reply text (has a default below)
//   REPLY_CHANNEL_TYPE     - optional, defaults to SPRINKLR_LIVE_CHAT
const SPRINKLR_BASE_URL = (process.env.SPRINKLR_BASE_URL || '').replace(/\/+$/, '');
const SPRINKLR_API_KEY = process.env.SPRINKLR_API_KEY || '';
const SPRINKLR_API_SECRET = process.env.SPRINKLR_API_SECRET || '';
const BOT_REPLY_TEXT =
  process.env.BOT_REPLY_TEXT || "Thanks for your message - this is an automated test reply from the webhook relay.";
const REPLY_CHANNEL_TYPE = process.env.REPLY_CHANNEL_TYPE || 'SPRINKLR_LIVE_CHAT';
// REQUIRED for v3 publish/message on Live Chat, per Sprinklr's own developer
// guide (publishing-template-api-v3-developer-guide): taxonomy.campaignId is
// a required field - "Campaign identifier to associate the message". This is
// NOT something we can derive from the webhook payload; it has to be an
// actual Campaign that exists in this Sprinklr account (Publishing >
// Campaigns, or wherever Campaigns are managed for this tenant). Set it here
// once you have it.
const SPRINKLR_CAMPAIGN_ID = process.env.SPRINKLR_CAMPAIGN_ID || '';

// Token is kept in memory, seeded from env vars at boot. Updated in place if
// a refresh succeeds. Lost on restart/redeploy - that's fine for testing;
// just re-set the env vars if that happens before you've wired persistence.
const tokenStore = {
  accessToken: process.env.SPRINKLR_ACCESS_TOKEN || '',
  refreshToken: process.env.SPRINKLR_REFRESH_TOKEN || '',
  lastRefreshAt: null,
  lastRefreshError: null,
};

// In-memory ring buffer of the last N events, just so you can see what Sprinklr is sending
// without digging through Render's log viewer. Resets on every deploy/restart - that's fine for testing.
const MAX_EVENTS = 100;
const recentEvents = [];
const processedIds = new Set();

// Maps caseNumber -> the case's internal Sprinklr id ("id" field on
// case.create/case.update payloads). Needed because the Case Update API
// (PUT /api/v3/case) takes the internal id, not the human-facing caseNumber,
// and message.created events only carry the caseNumber. Populated as we see
// case.create/case.update events for a case; cleared opportunistically like
// processedIds so it doesn't grow forever.
const caseIdByNumber = new Map();

// Maps caseNumber -> the last-seen "version" field from case.create/case.update
// payloads. Sprinklr's Case Update API may silently no-op a PUT that omits the
// current version (optimistic-concurrency token) even while still returning
// 204 - this is untested/unconfirmed for this tenant (no worked PUT example
// exists in the docs), but cheap to try since we already see version on every
// webhook payload.
const caseVersionByNumber = new Map();

// Phrases that, when a CUSTOMER sends them, mean "I'm done" - used to
// distinguish a customer-initiated closure from an agent closing the case
// from the Care Console. Deliberately simple/substring-based; this is a test
// harness, not NLU.
const CLOSING_PHRASE_REGEX =
  /\b(bye|goodbye|good bye|that'?s all|that'?ll be all|thats all|no more questions|nothing else|end chat|close chat|close this chat|that is all|thank you|thanks|thankyou)\b/i;
const CUSTOMER_CLOSE_REPLY_TEXT =
  process.env.CUSTOMER_CLOSE_REPLY_TEXT ||
  "Thanks for chatting with us today! I'm closing this conversation now - have a great day.";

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

// --- tiny https JSON request helper (no extra deps) -----------------------
function httpRequestJson(method, urlStr, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const bodyStr = body ? (typeof body === 'string' ? body : JSON.stringify(body)) : null;
    const req = https.request(
      {
        method,
        hostname: u.hostname,
        path: u.pathname + u.search,
        headers: {
          'Content-Type': 'application/json',
          ...(bodyStr ? { 'Content-Length': Buffer.byteLength(bodyStr) } : {}),
          ...headers,
        },
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => {
          let parsed = null;
          try {
            parsed = data ? JSON.parse(data) : null;
          } catch (e) {
            parsed = { _unparsed: data };
          }
          resolve({ status: res.statusCode, body: parsed });
        });
      }
    );
    req.on('error', reject);
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

// Best-guess refresh endpoint/format, per Sprinklr's documented pattern
// (POST /oauth/token with client credentials + refresh_token grant).
// NOT yet confirmed against this tenant - if this 404s/400s, check the
// exact path/params on developer.sprinklr.com for this API Application
// and adjust SPRINKLR_TOKEN_REFRESH_PATH below.
const REFRESH_PATH = process.env.SPRINKLR_TOKEN_REFRESH_PATH || '/api/oauth/token/refresh';

async function refreshAccessToken() {
  if (!SPRINKLR_BASE_URL || !SPRINKLR_API_KEY || !SPRINKLR_API_SECRET || !tokenStore.refreshToken) {
    tokenStore.lastRefreshError = 'Missing base URL, API key/secret, or refresh token - cannot refresh.';
    return false;
  }
  try {
    const resp = await httpRequestJson('POST', `${SPRINKLR_BASE_URL}${REFRESH_PATH}`, {
      body: {
        client_id: SPRINKLR_API_KEY,
        client_secret: SPRINKLR_API_SECRET,
        refresh_token: tokenStore.refreshToken,
        grant_type: 'refresh_token',
      },
    });
    const newAccess = resp.body && (resp.body.access_token || resp.body.accessToken);
    if (resp.status >= 200 && resp.status < 300 && newAccess) {
      tokenStore.accessToken = newAccess;
      if (resp.body.refresh_token || resp.body.refreshToken) {
        tokenStore.refreshToken = resp.body.refresh_token || resp.body.refreshToken;
      }
      tokenStore.lastRefreshAt = new Date().toISOString();
      tokenStore.lastRefreshError = null;
      return true;
    }
    tokenStore.lastRefreshError = `refresh failed: ${resp.status} ${JSON.stringify(resp.body)}`;
    return false;
  } catch (e) {
    tokenStore.lastRefreshError = `refresh request error: ${e.message}`;
    return false;
  }
}

// Reply to a case by posting a message back on the Live Chat channel.
//
// SWITCHED from v2 reply-on-case to v3 publish/message: v2 gave the same
// "Reply is not supported on the selected message" error across every body
// shape we tried (flat message / content.text / +inReplyToMessageId /
// +accountId), which turned out to be because v2 reply-on-case simply isn't
// the right endpoint here. Sprinklr's own developer guide
// (publishing-template-api-v3-developer-guide) confirms v3 publish/message
// has a Live-Chat-specific mode: "This API enhancement strictly works for
// channelType: SPRINKLR_LIVE_CHAT" - this is the documented, correct
// endpoint for this exact use case.
//
// Required fields per that guide for Live Chat:
//   accountId                      - our account/channel id (sourceId from the webhook payload)
//   content.text                   - the reply text
//   taxonomy.campaignId            - REQUIRED. A real Campaign must already
//                                     exist in this Sprinklr account; this
//                                     is NOT something we can derive from
//                                     the webhook payload. Set
//                                     SPRINKLR_CAMPAIGN_ID once you have one
//                                     (Publishing > Campaigns in the
//                                     platform, or ask your CSM where
//                                     Campaigns are managed for this tenant).
//   inReplyToMessageId              - the customer's own message id. Tried
//                                     channelMessageId alone first - v3
//                                     rejected it with "Unable to extract
//                                     data from message id", so now passing
//                                     the full composite "messageId" field
//                                     instead (ACCOUNT_<sourceId>_<time>_
//                                     <channelType>_<queue>_<channelMessageId>).
//   toProfile.channelType           - SPRINKLR_LIVE_CHAT
//   toProfile.channelId             - the RECIPIENT's channel id: the
//                                     customer's own senderProfile.channelId
//                                     from the webhook payload (NOT our own
//                                     Live Chat Application's channelId)
async function replyOnCase(caseNumber, message, inReplyToMessageId, accountId, recipientChannelId) {
  if (!SPRINKLR_BASE_URL || !SPRINKLR_API_KEY || !tokenStore.accessToken) {
    return { skipped: true, reason: 'Sprinklr API not configured (base URL / API key / access token missing)' };
  }
  if (!SPRINKLR_CAMPAIGN_ID) {
    return {
      skipped: true,
      reason: 'SPRINKLR_CAMPAIGN_ID is not set - taxonomy.campaignId is required by Sprinklr for this call and cannot be guessed. See the comment above replyOnCase().',
    };
  }

  const v3Base = SPRINKLR_BASE_URL.replace('api2.sprinklr.com', 'api3.sprinklr.com');

  const doCall = () =>
    httpRequestJson('POST', `${v3Base}/api/v3/publishing/message`, {
      headers: {
        Authorization: `Bearer ${tokenStore.accessToken}`,
        Key: SPRINKLR_API_KEY,
      },
      body: {
        accountId,
        content: { text: message },
        taxonomy: { campaignId: SPRINKLR_CAMPAIGN_ID },
        ...(inReplyToMessageId ? { inReplyToMessageId } : {}),
        toProfile: {
          channelType: REPLY_CHANNEL_TYPE,
          ...(recipientChannelId ? { channelId: recipientChannelId } : {}),
        },
      },
    });

  let resp = await doCall();
  if (resp.status === 401) {
    const refreshed = await refreshAccessToken();
    if (refreshed) resp = await doCall();
  }
  return resp;
}

// Close a case via the Case Update API (PUT /api/v3/case), used when the
// CUSTOMER signals in the chat that they're done (see CLOSING_PHRASE_REGEX).
// This is the customer-initiated counterpart to an agent closing the case
// from the Care Console status pill: the case ends up "Closed" either way,
// but here the close is triggered by the bot reacting to the customer's own
// words, not by an agent action - that's the distinguishing proof point.
//
// Requires the case's internal `id` (not caseNumber) - see caseIdByNumber.
async function closeCase(caseId, caseNumber, reason) {
  if (!SPRINKLR_BASE_URL || !SPRINKLR_API_KEY || !tokenStore.accessToken) {
    return { skipped: true, reason: 'Sprinklr API not configured (base URL / API key / access token missing)' };
  }
  if (!caseId) {
    return { skipped: true, reason: `No internal case id cached yet for caseNumber=${caseNumber} - can't call Case Update API.` };
  }

  const v3Base = SPRINKLR_BASE_URL.replace('api2.sprinklr.com', 'api3.sprinklr.com');
  // First attempt returned: "Valid query params must be provided for case
  // retrieval. Provide one from: 'id' or 'caseNumber' along with any
  // additional required param as per documentation." - so the identifier
  // has to be a QUERY PARAM on the PUT, not just a body field. Sending both
  // (query param for retrieval + body field for the update itself).
  const url = `${v3Base}/api/v3/case?id=${encodeURIComponent(caseId)}`;

  // The previous attempt (no version field) got a 204 from Sprinklr but the
  // case's status pill in Care Console never actually flipped to "Closed" -
  // confirmed by comparing against an agent-closed case side by side. Trying
  // the current `version` (optimistic-concurrency token, visible on every
  // case.create/case.update webhook payload) in case Sprinklr silently no-ops
  // a status write submitted against a stale/missing version while still
  // returning 204.
  const knownVersion = caseVersionByNumber.get(String(caseNumber));
  const body = {
    id: caseId,
    status: 'Closed',
    ...(knownVersion !== undefined ? { version: knownVersion } : {}),
  };

  const doCall = () =>
    httpRequestJson('PUT', url, {
      headers: {
        Authorization: `Bearer ${tokenStore.accessToken}`,
        Key: SPRINKLR_API_KEY,
      },
      body,
    });

  console.log(`[proof:customer_close_request] caseNumber=${caseNumber} caseId=${caseId} reason=${reason} url=${url} body=${JSON.stringify(body)}`);

  let resp = await doCall();
  if (resp.status === 401) {
    const refreshed = await refreshAccessToken();
    if (refreshed) resp = await doCall();
  }
  return resp;
}

// Read-only: fetch the case straight from Sprinklr right now, so we can
// verify the ACTUAL current status field without waiting on/guessing at
// webhook payload shapes or Care Console UI refresh timing. Protected by
// ADMIN_KEY like /logs.
async function getCase(caseId) {
  const v3Base = SPRINKLR_BASE_URL.replace('api2.sprinklr.com', 'api3.sprinklr.com');
  const url = `${v3Base}/api/v3/case?id=${encodeURIComponent(caseId)}`;
  const doCall = () =>
    httpRequestJson('GET', url, {
      headers: {
        Authorization: `Bearer ${tokenStore.accessToken}`,
        Key: SPRINKLR_API_KEY,
      },
    });
  let resp = await doCall();
  if (resp.status === 401) {
    const refreshed = await refreshAccessToken();
    if (refreshed) resp = await doCall();
  }
  return resp;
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

// Quick visibility into token state without dumping the actual token values.
app.get('/sprinklr-status', (req, res) => {
  if (ADMIN_KEY && req.query.key !== ADMIN_KEY) {
    return res.status(401).send('Missing or wrong ?key=');
  }
  res.json({
    configured: !!(SPRINKLR_BASE_URL && SPRINKLR_API_KEY && SPRINKLR_API_SECRET && tokenStore.accessToken),
    baseUrl: SPRINKLR_BASE_URL || null,
    hasAccessToken: !!tokenStore.accessToken,
    hasRefreshToken: !!tokenStore.refreshToken,
    lastRefreshAt: tokenStore.lastRefreshAt,
    lastRefreshError: tokenStore.lastRefreshError,
  });
});

// Read-only verification helper: GET /debug/case/23771?key=<ADMIN_KEY>
// Fetches the case fresh from Sprinklr right now and returns the raw JSON, so
// the actual current `status` field can be confirmed directly rather than
// inferred from webhook payload shape or Care Console UI refresh timing.
app.get('/debug/case/:caseNumber', async (req, res) => {
  if (ADMIN_KEY && req.query.key !== ADMIN_KEY) {
    return res.status(401).send('Missing or wrong ?key=');
  }
  const caseNumber = req.params.caseNumber;
  const caseId = caseIdByNumber.get(String(caseNumber));
  if (!caseId) {
    return res.status(404).json({ error: `No cached internal id for caseNumber=${caseNumber}. It needs to have appeared in a case.create/case.update webhook event since this process started.` });
  }
  try {
    const result = await getCase(caseId);
    res.json({ caseNumber, caseId, ...result });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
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

  // Also print to the Render log stream (visible without the /logs admin key),
  // so basic activity is visible even if the in-memory ring buffer is unreachable.
  console.log(
    `[webhook] type=${payload.type} eventId=${eventId} dup=${!!alreadySeen} ` +
      `brandPost=${payload.payload && payload.payload.brandPost} ` +
      `caseNumber=${payload.payload && payload.payload.associatedCaseNumber}`
  );

  // --- Proof-of-data logging (end-to-end verification round) -------------
  // Full-ish payload dump so we can SEE the actual data Sprinklr sends on
  // each event type, not just a one-line summary. Truncated so one huge
  // event doesn't blow out the Render log line.
  if (!alreadySeen) {
    const p = payload.payload || {};
    if (payload.type === 'message.created') {
      console.log(
        `[proof:message] case=${p.associatedCaseNumber} brandPost=${p.brandPost} ` +
          `from=${p.senderProfile && p.senderProfile.channelId} ` +
          `text=${JSON.stringify((p.content && p.content.text) || null)} ` +
          `created=${p.createdTime}`
      );
    } else if (payload.type === 'case.create') {
      console.log(`[proof:case.create] raw=${JSON.stringify(p).slice(0, 2000)}`);
      if (p.caseNumber && p.id) caseIdByNumber.set(String(p.caseNumber), p.id);
      if (p.caseNumber && p.version !== undefined) caseVersionByNumber.set(String(p.caseNumber), p.version);
    } else if (payload.type === 'case.update') {
      // Dumping the full case.update payload (trimmed) so we can see exactly
      // which field carries status (Open/Closed/etc) once an agent closes a
      // case - we haven't captured this shape yet.
      console.log(`[proof:case.update] raw=${JSON.stringify(p).slice(0, 2000)}`);
      if (p.caseNumber && p.id) caseIdByNumber.set(String(p.caseNumber), p.id);
      if (p.caseNumber && p.version !== undefined) caseVersionByNumber.set(String(p.caseNumber), p.version);
    }
  }

  // --- Bot-to-agent handover relay --------------------------------------
  // Only react to genuine inbound customer messages, not our own bot replies
  // (those come back through the same webhook as brandPost: true) and not
  // duplicates/already-processed events.
  if (!alreadySeen && payload.type === 'message.created') {
    const msg = payload.payload || {};
    const isCustomerMessage = msg.brandPost === false;
    const caseNumber = msg.associatedCaseNumber;
    if (isCustomerMessage && caseNumber) {
      const recipientChannelId = msg.senderProfile && msg.senderProfile.channelId;
      const customerText = (msg.content && msg.content.text) || '';
      const isClosingMessage = CLOSING_PHRASE_REGEX.test(customerText);
      const replyText = isClosingMessage ? CUSTOMER_CLOSE_REPLY_TEXT : BOT_REPLY_TEXT;

      console.log(
        `[webhook] relay triggered for case ${caseNumber}, messageId=${msg.messageId}, ` +
          `channelMessageId=${msg.channelMessageId}, accountId=${msg.sourceId}, recipientChannelId=${recipientChannelId}, ` +
          `isClosingMessage=${isClosingMessage}`
      );
      // v3 publish/message rejected the bare channelMessageId with "Unable to
      // extract data from message id" - trying the full composite messageId
      // instead (ACCOUNT_<sourceId>_<time>_<channelType>_<queue>_<channelMessageId>),
      // since that's Sprinklr's own documented identifier for a message and
      // the v3 endpoint may need the extra context encoded in it to resolve
      // the conversation/thread.
      replyOnCase(caseNumber, replyText, msg.messageId, msg.sourceId, recipientChannelId)
        .then((result) => {
          recordEvent({
            at: new Date().toISOString(),
            kind: 'bot_reply_attempt',
            caseNumber,
            isClosingMessage,
            result,
          });
          console.log(`[bot_reply_attempt] case=${caseNumber} result=${JSON.stringify(result)}`);

          // Customer said something like "bye"/"that's all, thanks" -> the
          // BOT closes the case on the customer's behalf. This is the
          // customer-initiated closure path (Scenario B), distinct from an
          // agent closing the case from the Care Console (Scenario A).
          if (isClosingMessage) {
            const caseId = caseIdByNumber.get(String(caseNumber));
            console.log(`[proof:customer_close_triggered] case=${caseNumber} text=${JSON.stringify(customerText)} cachedCaseId=${caseId || null}`);
            closeCase(caseId, caseNumber, 'customer_closing_phrase_detected')
              .then((closeResult) => {
                recordEvent({
                  at: new Date().toISOString(),
                  kind: 'customer_close_attempt',
                  caseNumber,
                  triggerText: customerText,
                  result: closeResult,
                });
                console.log(`[proof:customer_close_attempt] case=${caseNumber} result=${JSON.stringify(closeResult)}`);
              })
              .catch((err) => {
                recordEvent({
                  at: new Date().toISOString(),
                  kind: 'customer_close_error',
                  caseNumber,
                  error: err.message,
                });
                console.log(`[proof:customer_close_error] case=${caseNumber} error=${err.message}`);
              });
          }
        })
        .catch((err) => {
          recordEvent({
            at: new Date().toISOString(),
            kind: 'bot_reply_error',
            caseNumber,
            error: err.message,
          });
          console.log(`[bot_reply_error] case=${caseNumber} error=${err.message}`);
        });
    }
  }
});

app.listen(PORT, () => {
  console.log(`Sprinklr webhook receiver listening on port ${PORT}`);
});
