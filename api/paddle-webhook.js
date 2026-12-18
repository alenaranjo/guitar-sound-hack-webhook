import crypto from "crypto";
import { initializeApp, cert, getApps } from "firebase-admin/app";
import { getDatabase } from "firebase-admin/database";

const TARGET_PRICE_ID = "pri_01ma5fhpjw7za8nabfgxgxsn93";

function getDb() {
  if (!getApps().length) {
    const rawServiceAccount = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
    const databaseURL = process.env.FIREBASE_DATABASE_URL;
    if (!rawServiceAccount || !databaseURL) {
      throw new Error("Missing Firebase environment variables");
    }
    const serviceAccount = JSON.parse(rawServiceAccount);
    initializeApp({
      credential: cert(serviceAccount),
      databaseURL,
    });
  }
  return getDatabase();
}

function getRawBody(req) {
  return new Promise((resolve, reject) => {
    if (typeof req.body === "string") {
      resolve(req.body);
      return;
    }
    if (Buffer.isBuffer(req.body)) {
      resolve(req.body.toString("utf8"));
      return;
    }
    const chunks = [];
    req.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function verifyPaddleSignature(rawBody, signatureHeader, secret, maxAgeSec = 300) {
  if (!signatureHeader || !secret) return false;

  const parts = signatureHeader.split(";").reduce((acc, item) => {
    const [key, val] = item.trim().split("=");
    if (key && val) acc[key] = val;
    return acc;
  }, {});

  const ts = parts.ts;
  const h1 = parts.h1;
  if (!ts || !h1) return false;

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - Number(ts)) > maxAgeSec) return false;

  const signedPayload = `${ts}:${rawBody}`;
  const computedHmac = crypto
    .createHmac("sha256", secret)
    .update(signedPayload)
    .digest("hex");

  const expectedBuf = Buffer.from(h1, "utf8");
  const computedBuf = Buffer.from(computedHmac, "utf8");
  if (expectedBuf.length !== computedBuf.length) return false;

  return crypto.timingSafeEqual(expectedBuf, computedBuf);
}

function extractUserKey(data) {
  const custom = data?.custom_data || data?.customData || {};
  const rawId = custom.uid || custom.userId || custom.user_id || data?.customer?.email || "";
  return String(rawId).trim().replace(/[.#$[\]/]/g, "_");
}

function matchesTargetPrice(data) {
  const items = Array.isArray(data?.items) ? data.items : [];
  return items.some((item) => item?.price?.id === TARGET_PRICE_ID || item?.price_id === TARGET_PRICE_ID);
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const rawBody = await getRawBody(req);
    const sigHeader = req.headers["paddle-signature"];
    const secret = process.env.PADDLE_WEBHOOK_SECRET;

    if (!verifyPaddleSignature(rawBody, sigHeader, secret)) {
      return res.status(401).json({ error: "Invalid signature" });
    }

    const event = JSON.parse(rawBody);

    if (event.event_type === "transaction.completed") {
      const tx = event.data || {};
      if (!matchesTargetPrice(tx)) {
        return res.status(200).json({ ignored: true, reason: "Price mismatch" });
      }

      const userKey = extractUserKey(tx);
      if (!userKey) {
        return res.status(400).json({ error: "Missing user identifier in custom_data" });
      }

      const db = getDb();
      await db.ref(`users/${userKey}`).update({
        hasLabAccess: true,
        paddleTransactionId: tx.id || null,
        paddleCustomerId: tx.customer_id || null,
        labAccessUpdatedAt: new Date().toISOString(),
      });
    }

    return res.status(200).json({ received: true });
  } catch (err) {
    return res.status(500).json({ error: err.message || "Webhook error" });
  }
}
