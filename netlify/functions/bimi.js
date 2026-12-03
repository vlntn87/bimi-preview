// Netlify Function: looks up a domain's BIMI + DMARC records and fetches the published SVG.
// No dependencies (Node 18+ built-ins only).
const dns = require("dns").promises;
const net = require("net");

const MAX_SVG = 200000;
const json = (code, body, cache) => ({
  statusCode: code,
  headers: { "Content-Type": "application/json", "Cache-Control": cache || "no-store" },
  body: JSON.stringify(body),
});

function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const l = ip.toLowerCase();
  return l === "::1" || l === "::" || l.startsWith("fc") || l.startsWith("fd") || l.startsWith("fe80") || l.startsWith("::ffff:");
}

async function txt(name) {
  const r = await fetch("https://dns.google/resolve?" + new URLSearchParams({ name, type: "TXT" }), {
    headers: { Accept: "application/json" },
  });
  const d = await r.json();
  return (d.Answer || []).filter((a) => a.type === 16).map((a) => a.data.replace(/"\s*"/g, "").replace(/^"|"$/g, ""));
}

async function getPublic(url, accept) {
  for (let i = 0; i < 4; i++) {
    const u = new URL(url);
    if (u.protocol !== "https:") throw new Error("Logo URL must be https: " + url);
    const addrs = await dns.lookup(u.hostname, { all: true });
    if (!addrs.length || addrs.some((a) => isPrivate(a.address))) throw new Error("Refusing to fetch a non-public address");
    const res = await fetch(url, { redirect: "manual", headers: { Accept: accept, "User-Agent": "bimi-preview" } });
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.get("location")) {
      url = new URL(res.headers.get("location"), url).toString();
      continue;
    }
    if (!res.ok) throw new Error("Logo server returned HTTP " + res.status);
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_SVG) throw new Error("Logo file is larger than 200 KB");
    return buf.toString("utf8");
  }
  throw new Error("Too many redirects fetching the logo");
}


// ---------- certificate analysis (VMC / CMC) ----------
const crypto = require("crypto");
const zlib = require("zlib");
const SUBJ_LABELS = {
  CN: "Common name", O: "Organization", C: "Country", ST: "State/Province", L: "Locality", street: "Street",
  serialNumber: "Registration no.", businessCategory: "Business category",
  jurisdictionC: "Jurisdiction country", jurisdictionST: "Jurisdiction state", jurisdictionL: "Jurisdiction locality",
  "1.3.6.1.4.1.311.60.2.1.3": "Jurisdiction country", "1.3.6.1.4.1.311.60.2.1.2": "Jurisdiction state",
  "2.5.4.15": "Business category", "2.5.4.9": "Street", "2.5.4.5": "Registration no.",
  "1.3.6.1.4.1.53087.1.13": "Mark type", "1.3.6.1.4.1.53087.1.3": "Trademark country/region",
  "1.3.6.1.4.1.53087.1.4": "Trademark registration", "1.3.6.1.4.1.53087.1.2": "Trademark office",
};
const parseDN = (str) => String(str || "").split("\n").filter(Boolean).map((l) => {
  const i = l.indexOf("="); const k = l.slice(0, i).trim(), v = l.slice(i + 1).trim().replace(/\\(.)/g, "$1");
  return [SUBJ_LABELS[k] || k, v];
});
const OID = (hex) => Buffer.from(hex.replace(/\s/g, ""), "hex");
const OID_LOGOTYPE = OID("2B06010505070 10C".replace(/\s/g, ""));       // 1.3.6.1.5.5.7.1.12
const OID_SCT = OID("2B06010401D679020402");                              // 1.3.6.1.4.1.11129.2.4.2
const OID_POL_VMC = OID("2B0601040183 9E5F0101".replace(/\s/g, ""));      // 1.3.6.1.4.1.53087.1.1
const OID_POL_CMC = OID("2B0601040183 9E5F0105".replace(/\s/g, ""));      // 1.3.6.1.4.1.53087.1.5

function extractLogotype(der) {
  const marker = Buffer.from("data:image/svg+xml;base64,");
  const idx = der.indexOf(marker);
  if (idx < 0) return null;
  for (const hs of [2, 3, 4]) {
    const p = idx - hs;
    if (p < 0 || der[p] !== 0x16) continue;
    let len, hdr;
    if (der[p + 1] < 0x80) { hdr = 2; len = der[p + 1]; }
    else { const n = der[p + 1] & 0x7f; hdr = 2 + n; len = der.readUIntBE(p + 2, n); }
    if (p + hdr !== idx) continue;
    let raw = Buffer.from(der.slice(idx + marker.length, idx + len).toString("latin1"), "base64");
    if (raw[0] === 0x1f && raw[1] === 0x8b) raw = zlib.gunzipSync(raw);
    return raw.toString("utf8");
  }
  return null;
}

function analyzeCert(pemText, domain, publishedSvg) {
  const blocks = pemText.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  if (!blocks.length) throw new Error("No certificate found in the a= file");
  const certs = blocks.map((b) => new crypto.X509Certificate(b));
  const leaf = certs[0], der = leaf.raw;
  const from = new Date(leaf.validFrom), to = new Date(leaf.validTo), now = new Date();
  const subject = parseDN(leaf.subject);
  const sans = (leaf.subjectAltName || "").split(",").map((x) => x.trim().replace(/^DNS:/, "")).filter(Boolean);
  const markType = (subject.find(([k]) => k === "Mark type") || [])[1] || null;
  const orgDomain = domain.split(".").slice(-2).join(".");
  const covered = sans.some((s) => s === domain || s === orgDomain || (s.startsWith("*.") && domain.endsWith(s.slice(1))));
  let type = "Unknown";
  if (der.indexOf(OID_POL_CMC) >= 0) type = "Common Mark Certificate (CMC)";
  else if (der.indexOf(OID_POL_VMC) >= 0) type = "Verified Mark Certificate (VMC)";
  const embedded = extractLogotype(der);
  let logoMatches = null;
  if (embedded && publishedSvg) {
    const norm = (t) => t.replace(/\r\n/g, "\n").trim();
    logoMatches = norm(embedded) === norm(publishedSvg) ||
      crypto.createHash("sha256").update(embedded).digest("hex") === crypto.createHash("sha256").update(publishedSvg).digest("hex");
  }
  let chainValid = null;
  if (certs.length > 1) {
    chainValid = true;
    for (let i = 0; i < certs.length - 1; i++) {
      try { if (!certs[i].verify(certs[i + 1].publicKey)) chainValid = false; } catch (e) { chainValid = false; }
    }
  }
  return {
    type, markType, serial: leaf.serialNumber, notBefore: from.toISOString(), notAfter: to.toISOString(),
    daysLeft: Math.floor((to - now) / 86400000), expired: to < now, notYetValid: from > now,
    issuer: parseDN(leaf.issuer), subject, sans, domainCovered: covered,
    hasLogotype: der.indexOf(OID_LOGOTYPE) >= 0, hasCT: der.indexOf(OID_SCT) >= 0,
    embeddedLogo: embedded !== null, logoMatchesPublished: logoMatches,
    chainLength: certs.length, chainSignaturesValid: chainValid, fingerprint256: leaf.fingerprint256,
  };
}
exports.analyzeCert = analyzeCert;

exports.handler = async (event) => {
  try {
    const q = event.queryStringParameters || {};
    const domain = String(q.domain || "").trim().toLowerCase().replace(/\.$/, "");
    const selector = /^[a-z0-9_-]{1,63}$/i.test(q.selector || "") ? q.selector : "default";
    if (!/^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/.test(domain)) return json(400, { error: "Enter a valid domain, e.g. example.com" });

    const parts = domain.split(".");
    const names = [`${selector}._bimi.${domain}`];
    if (parts.length > 2) names.push(`${selector}._bimi.${parts.slice(-2).join(".")}`);
    let record = null, foundAt = null;
    for (const n of names) {
      record = (await txt(n)).find((r) => /^v=bimi1/i.test(r.trim()));
      if (record) { foundAt = n; break; }
    }
    // DMARC (BIMI needs an enforcing policy)
    let dmarc = null;
    for (const n of [`_dmarc.${domain}`, parts.length > 2 ? `_dmarc.${parts.slice(-2).join(".")}` : null].filter(Boolean)) {
      dmarc = (await txt(n)).find((r) => /^v=dmarc1/i.test(r.trim()));
      if (dmarc) break;
    }
    const policy = dmarc ? ((dmarc.match(/\bp=\s*([a-z]+)/i) || [])[1] || "").toLowerCase() : null;
    const base = { domain, selector, foundAt, record, dmarc, dmarcPolicy: policy, dmarcEnforced: policy === "quarantine" || policy === "reject" };

    if (!record) return json(404, { ...base, error: `No BIMI record found at ${names.join(" or ")}` });
    const l = record.match(/\bl=\s*([^;\s]*)/i), a = record.match(/\ba=\s*([^;\s]*)/i);
    const logoUrl = l && l[1], authorityUrl = (a && a[1]) || null;
    if (!logoUrl) return json(422, { ...base, error: "BIMI record has no logo URL (l=)" });
    const svg = await getPublic(logoUrl, "image/svg+xml");
    if (!/<svg\b/i.test(svg)) return json(422, { ...base, logoUrl, authorityUrl, error: "The logo URL did not return an SVG" });
    let cert = null, certError = null;
    if (authorityUrl && !q.nocert) {
      try { cert = analyzeCert(await getPublic(authorityUrl, "application/x-pem-file,*/*"), domain, svg); }
      catch (e) { certError = String(e.message || e); }
    }
    return json(200, { ...base, logoUrl, authorityUrl, svg, cert, certError }, q.nocert ? "public, max-age=3600" : undefined);
  } catch (e) {
    return json(500, { error: String(e.message || e) });
  }
};
