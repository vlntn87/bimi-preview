// Netlify Function: looks up a domain's BIMI + DMARC records and fetches the published SVG.
// No dependencies (Node 18+ built-ins only).
const dns = require("dns").promises;
const net = require("net");

const MAX_SVG = 200000;
const json = (code, body) => ({
  statusCode: code,
  headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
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
    return json(200, { ...base, logoUrl, authorityUrl, svg });
  } catch (e) {
    return json(500, { error: String(e.message || e) });
  }
};
