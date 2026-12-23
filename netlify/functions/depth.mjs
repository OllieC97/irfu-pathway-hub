// Shared U21 depth chart: one record, read and written by anyone signed in to the site.
// Keeps the last 30 versions so a bad move can be put back.
import { getStore } from "@netlify/blobs";
import { createHash } from "node:crypto";

const TOKEN_SHA256 = "77211651cc1ba97cd109f3481552958e6816bfda6538c01bf316c2ea944eae09";

export default async (req) => {
  const t = req.headers.get("x-irfu") || "";
  if (createHash("sha256").update(t).digest("hex") !== TOKEN_SHA256) {
    return new Response("Not signed in", { status: 401 });
  }
  const store = getStore({ name: "u21-depth", consistency: "strong" });
  if (req.method === "GET") {
    const cur = (await store.get("current", { type: "json" })) || null;
    const hist = (await store.get("history", { type: "json" })) || [];
    return Response.json({ current: cur, history: hist.map((h) => ({ who: h.who, updatedAt: h.updatedAt, note: h.note || "" })) },
      { headers: { "cache-control": "no-store" } });
  }
  if (req.method === "PUT") {
    let body;
    try { body = await req.json(); } catch { return new Response("Bad request", { status: 400 }); }
    const who = String(body.who || "").trim().slice(0, 40) || "Staff";
    const order = {};
    for (let s = 1; s <= 15; s++) {
      const col = Array.isArray(body.order && body.order[s]) ? body.order[s] : [];
      order[s] = col.slice(0, 12).map((x) => String(x).slice(0, 80));
    }
    const rec = { who, order, note: String(body.note || "").slice(0, 120), updatedAt: new Date().toISOString() };
    if (body.restore !== undefined) {
      const hist = (await store.get("history", { type: "json" })) || [];
      const old = hist[Number(body.restore)];
      if (!old) return new Response("Not found", { status: 404 });
      rec.order = old.order; rec.note = "Put back the version from " + old.updatedAt;
    }
    const prev = await store.get("current", { type: "json" });
    if (prev) {
      const hist = (await store.get("history", { type: "json" })) || [];
      hist.unshift(prev);
      await store.setJSON("history", hist.slice(0, 30));
    }
    await store.setJSON("current", rec);
    return Response.json({ ok: true, current: rec });
  }
  return new Response("Method not allowed", { status: 405 });
};
