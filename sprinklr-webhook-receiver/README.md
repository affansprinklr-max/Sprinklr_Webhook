# Sprinklr webhook receiver (test)

Tiny server that catches the webhook POSTs Sprinklr sends - Case Created, Case Updated, Message Received - so you can wire up and test the webhook in your partner playground before any real bot exists.

What it does:
- Answers Sprinklr's "Verify Webhook" check
- Checks the signature if you set a shared secret
- Logs every event into memory, viewable at `/logs`
- Dedupes repeated events by id

## Deploy on Render

1. **Get this code into a GitHub repo.**
   - Easiest way with no git installed: go to github.com, create a new empty repo, then use "Add file > Upload files" and drag in every file from this folder (keep the names exactly as they are).
2. **Go to [render.com](https://render.com)**, sign in, click **New +** → **Web Service**.
3. Connect the GitHub repo you just made.
4. Settings:
   - **Runtime:** Node
   - **Build command:** `npm install`
   - **Start command:** `npm start`
   - **Instance type:** Free is fine for testing
5. Under **Environment**, add:
   - `WEBHOOK_SECRET` → the exact same Pre-Shared Key you'll enter in Sprinklr's webhook form
   - `ADMIN_KEY` → any password you pick, used to view `/logs`
6. Click **Create Web Service**. Render gives you a URL like `https://your-app-name.onrender.com`.

## Wire it into Sprinklr

1. In the playground: Settings → APIs & Integrations → Webhooks → Add Webhook.
2. Callback URL: `https://your-app-name.onrender.com/webhook`
3. Authentication type: Pre-Shared Key → same value as `WEBHOOK_SECRET` above.
4. Subscriptions: add Case Created, Case Updated, Message Received.
5. Click Verify Webhook - should come back success. Sprinklr sends an empty test POST with `subscription-id: TEST_ID`, and this server answers it with 200 automatically.

## Checking it worked

Visit `https://your-app-name.onrender.com/logs?key=<your ADMIN_KEY>` any time to see every event received, most recent first - including the verification ping and any real Case/Message events once you trigger them in the playground.

## Note on Render's free tier

A free web service sleeps after a period of no traffic and takes a few seconds to wake on the next request. If Sprinklr's first delivery attempt times out while it's waking up, Sprinklr will usually retry - but for anything beyond quick testing, move to a paid instance so it stays warm.
