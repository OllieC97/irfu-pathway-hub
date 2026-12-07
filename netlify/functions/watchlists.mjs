// Shared watchlists: one record per staff member, readable by anyone signed in to the site.
import { getStore } from "@netlify/blobs";
import { createHash } from "node:crypto";

const TOKEN_SHA256 = "77211651cc1ba97cd109f3481552958e6816bfda6538c01bf316c2ea944eae09";

export default async (req) => {
  const t = req.headers.get("x-irfu") || "";
  if (createHash("sha256").update(t).digest("hex") !== TOKEN_SHA256) {
    return new Response("Not signed in", { status: 401 });
  }
  const store = getStore({ name: "watchlists", consistency: "strong" });
  if (req.method === "GET") {
    const { blobs } = await store.list();
    const out = {};
    for (const b of blobs) {
      const v = await store.get(b.key, { type: "json" });
      if (v && v.who) out[v.who] = v;
    }
    return Response.json(out, { headers: { "cache-control": "no-store" } });
  }
  if (req.method === "PUT") {
    let body;
    try { body = await req.json(); } catch { return new Response("Bad request", { status: 400 }); }
    const who = String(body.who || "").trim().slice(0, 40);
    if (!who) return new Response("Name needed", { status: 400 });
    const lists = (Array.isArray(body.lists) ? body.lists : []).slice(0, 10).map((l) => ({
      name: String(l.name || "Watchlist").slice(0, 60),
      ids: (Array.isArray(l.ids) ? l.ids : []).slice(0, 400).map((x) => String(x).slice(0, 80)),
    }));
    const rec = { who, lists, updatedAt: new Date().toISOString() };
    await store.setJSON(encodeURIComponent(who.toLowerCase()), rec);
    return Response.json({ ok: true });
  }
  return new Response("Method not allowed", { status: 405 });
};

