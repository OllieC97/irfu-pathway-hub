// Netlify build step: re-lock every page with the staff password set in Netlify
// (environment variable SITE_PASSWORD). Pages are committed locked with BUILD_KEY,
// so the readable content never sits in GitHub and the staff password never leaves Netlify.
import { readFileSync, writeFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { pbkdf2Sync, randomBytes, createCipheriv, createDecipheriv } from "node:crypto";

const BUILD_KEY = (process.env.BUILD_KEY || "").normalize("NFC").trim();
const SITE_PASSWORD = (process.env.SITE_PASSWORD || "").normalize("NFC").trim();
if (!BUILD_KEY || !SITE_PASSWORD) {
  console.error("Set BUILD_KEY and SITE_PASSWORD in Netlify: Project configuration > Environment variables.");
  process.exit(1);
}
if (SITE_PASSWORD.length < 12) { console.error("SITE_PASSWORD must be at least 12 characters."); process.exit(1); }

// Sections with their own password: file name -> environment variable (falls back to SITE_PASSWORD if unset)
const SECTION_PASSWORDS = { "ail.enc": "AIL_PASSWORD", "cc_totw.enc": "TOTW_PASSWORD", "activity.enc": "AIL_PASSWORD" };
const key = (pw, salt) => pbkdf2Sync(Buffer.from(pw, "utf8"), salt, 250000, 32, "sha256");
function relock(D, pw = SITE_PASSWORD) {
  const ct = Buffer.from(D.c, "base64");
  const dec = createDecipheriv("aes-256-gcm", key(BUILD_KEY, Buffer.from(D.s, "base64")), Buffer.from(D.i, "base64"));
  dec.setAuthTag(ct.subarray(ct.length - 16));
  const plain = Buffer.concat([dec.update(ct.subarray(0, ct.length - 16)), dec.final()]);
  const salt = randomBytes(16), iv = randomBytes(12);
  const enc = createCipheriv("aes-256-gcm", key(pw, salt), iv);
  const out = Buffer.concat([enc.update(plain), enc.final(), enc.getAuthTag()]);
  return { s: salt.toString("base64"), i: iv.toString("base64"), c: out.toString("base64") };
}
function walk(dir) {
  return readdirSync(dir).flatMap((f) => { const p = join(dir, f); return statSync(p).isDirectory() ? walk(p) : [p]; });
}
let n = 0;
for (const p of walk("site")) {
  if (p.endsWith(".enc")) {
    const v = SECTION_PASSWORDS[p.split("/").pop().split("__")[0].replace(/\.enc$/, "") + ".enc"]; // download files: "<section>__<id>.enc"
    const own = v ? (process.env[v] || "").normalize("NFC").trim() : "";
    if (v && own && own.length < 8) { console.error(v + " must be at least 8 characters."); process.exit(1); }
    writeFileSync(p, JSON.stringify(relock(JSON.parse(readFileSync(p, "utf8")), own || SITE_PASSWORD))); n++;
    if (own) console.log("  " + p + " locked with its own password (" + v + ")");
  } else if (p.endsWith(".html")) {
    const t = readFileSync(p, "utf8");
    const m = t.match(/const D=(\{[^\n]*?\});/);
    if (!m) continue;
    writeFileSync(p, t.slice(0, m.index) + "const D=" + JSON.stringify(relock(JSON.parse(m[1]))) + ";" + t.slice(m.index + m[0].length)); n++;
  }
}
console.log("Re-locked " + n + " files with SITE_PASSWORD.");
