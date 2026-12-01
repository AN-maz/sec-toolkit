// URL Inspector: local heuristic phishing checks. Nothing is fetched.
window.UrlTool = (() => {
  const SUSPICIOUS_TLDS = ["tk","ml","ga","cf","gq","xyz","top","buzz","click","work","link","rest","fit","surf"];
  const SHORTENERS = ["bit.ly","tinyurl.com","t.co","goo.gl","is.gd","cutt.ly","rb.gy","shorturl.at","tiny.cc","rebrand.ly"];
  const BRANDS = ["paypal","google","apple","microsoft","amazon","netflix","facebook","instagram","whatsapp","binance","bca","bri","mandiri","gopay","ovo","dana","tokopedia","shopee"];
  const HOMOGLYPHS = { "0":"o","1":"l","3":"e","5":"s","7":"t","@":"a","vv":"w","rn":"m" };

  function analyze(input) {
    let u;
    try { u = new URL(input.trim()); } catch (e) { return { error: "Not a parsable URL — check the format." }; }
    const flags = [];
    const host = u.hostname.toLowerCase();
    const registrable = host.replace(/^(www\.)/, "");

    if (u.protocol === "http:") {
      flags.push({ level: "warn", text: "Uses plain HTTP — traffic (including credentials) is unencrypted." });
    } else {
      flags.push({ level: "ok", text: `HTTPS connection (${u.protocol}).` });
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      flags.push({ level: "bad", text: "Host is a raw IP address — legitimate services almost never link you to bare IPs." });
    }

    if (host.includes("xn--")) {
      flags.push({ level: "bad", text: "Punycode domain (xn--) — an IDN homoglyph domain that can visually imitate real brands." });
    }

    const deLeeted = registrable.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s");
    const official = (b) => registrable === b || registrable === b + ".com" || registrable === b + ".co.id";
    for (const brand of BRANDS) {
      if (deLeeted !== registrable && deLeeted.includes(brand) && !official(brand)) {
        flags.push({ level: "bad", text: `Domain looks like "${brand}" with character substitutions (homoglyph/typosquat): ${registrable}` });
      } else if (registrable.includes(brand) && !official(brand)) {
        flags.push({ level: "bad", text: `Domain mentions "${brand}" but is NOT the official domain — classic brand-impersonation pattern.` });
      }
    }

    const tld = registrable.split(".").pop();
    if (SUSPICIOUS_TLDS.includes(tld)) {
      flags.push({ level: "warn", text: `.${tld} is a cheap/free TLD heavily abused for phishing campaigns.` });
    }

    if (SHORTENERS.includes(registrable)) {
      flags.push({ level: "warn", text: "URL shortener — the real destination is hidden until you click." });
    }

    if (u.username || u.password) {
      flags.push({ level: "bad", text: "Credentials embedded in the URL (user@host) — a trick to make the host look legitimate." });
    }

    const labels = host.split(".");
    if (labels.length > 4) {
      flags.push({ level: "warn", text: `Unusually deep subdomain chain (${labels.length} labels) — attackers hide the real host deep in the middle of the name.` });
    }

    if (u.search.length > 0 && /(%40|@|redirect|url=|next=|continue=)/i.test(u.search)) {
      flags.push({ level: "warn", text: "Query string contains redirect-style parameters — open-redirect / credential-phishing lures often live here." });
    }

    if (!flags.some(f => f.level === "bad" || f.level === "warn")) {
      flags.push({ level: "ok", text: "No red flags from local heuristics — still verify visually, heuristics are not a verdict." });
    }

    return { host, protocol: u.protocol, path: u.pathname, tld, flags };
  }

  return { analyze };
})();
