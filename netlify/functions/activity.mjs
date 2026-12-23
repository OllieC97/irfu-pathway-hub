// Anonymous site activity: page views, views inside a page and downloads.
// POST (anyone signed in to the site): records one event. No names, no IP addresses.
// GET  (owner only): returns the events, checked against the AIL_PASSWORD set in Netlify.
import { getStore } from "@netlify/blobs";
import { createHash, timingSafeEqual } from "node:crypto";

const TOKEN_SHA256 = "77211651cc1ba97cd109f3481552958e6816bfda6538c01bf316c2ea944eae09";
const MAX_PER_DAY = 5000;
const clip = (v, n) => String(v == null ? "" : v).replace(/[\u0000-\u001f]/g, " ").trim().slice(0, n);
const sha = (s) => createHash("sha256").update(s).digest();

function device(ua) {
  ua = ua || "";
  const kind = /iPad|Tablet/i.test(ua) ? "Tablet" : /Mobi|iPhone|Android/i.test(ua) ? "Phone" : "Computer";
  const os = /iPhone|iPad|iOS/i.test(ua) ? "iOS" : /Android/i.test(ua) ? "Android" : /Mac OS X|Macintosh/i.test(ua) ? "Mac" : /Windows/i.test(ua) ? "Windows" : "Other";
  const br = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : "Other";
  return { kind, os, br };
}

export default async (req, context) => {
  const store = getStore({ name: "site-activity", consistency: "strong" });
  if (req.method === "POST") {
    const t = req.headers.get("x-irfu") || "";
    if (createHash("sha256").update(t).digest("hex") !== TOKEN_SHA256) return new Response("Not signed in", { status: 401 });
    let b;
    try { b = await req.json(); } catch { return new Response("Bad request", { status: 400 }); }
    const ev = ["page", "view", "download"].includes(b.ev) ? b.ev : null;
    if (!ev) return new Response("Bad request", { status: 400 });
    const geo = (context && context.geo) || {};
    const d = device(req.headers.get("user-agent"));
    const now = new Date();
    const rec = {
      at: now.toISOString(), ev,
      page: clip(b.page, 80), view: clip(b.view, 80), file: clip(b.file, 140),
      dev: clip(b.dev, 16),               // random id kept on the device: counts devices, not people
      kind: d.kind, os: d.os, br: d.br,
      city: clip(geo.city, 60), country: clip(geo.country && (geo.country.name || geo.country.code), 60),
    };
    const key = "d/" + now.toISOString().slice(0, 10);
    const day = (await store.get(key, { type: "json" })) || [];
    if (day.length < MAX_PER_DAY) { day.push(rec); await store.setJSON(key, day); }
    return new Response(null, { status: 204 });
  }
  if (req.method === "GET") {
    const own = (process.env.AIL_PASSWORD || "").normalize("NFC").trim();
    const given = (req.headers.get("x-act") || "").normalize("NFC").trim();
    if (!own) return new Response("AIL_PASSWORD is not set in Netlify", { status: 503 });
    if (!given || !timingSafeEqual(sha(own), sha(given))) return new Response("Wrong password", { status: 403 });
    const days = Math.min(Math.max(parseInt(new URL(req.url).searchParams.get("days") || "30", 10) || 30, 1), 180);
    const out = [];
    for (let i = 0; i < days; i++) {
      const d = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10);
      const arr = await store.get("d/" + d, { type: "json" });
      if (arr) out.push(...arr);
    }
    return Response.json({ days, events: out }, { headers: { "cache-control": "no-store" } });
  }
  return new Response("Method not allowed", { status: 405 });
};
