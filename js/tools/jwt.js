// JWT Analyzer: decode + flag common weaknesses. Pure local parsing.
window.JwtTool = (() => {
  const WEAK_ALGS = { none: "Token accepts no signature at all — anyone can forge it.", HS256: "Symmetric HMAC — fine if the secret is strong, but vulnerable if the secret leaks or is brute-forceable.", HS384: "", HS512: "" };

  function b64urlDecode(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    return atob(s);
  }

  function analyze(token) {
    const flags = [];
    const parts = token.trim().split(".");
    if (parts.length < 2 || parts.length > 3) {
      return { error: "Not a valid JWT structure — expected 3 dot-separated base64url segments." };
    }
    let header, payload;
    try {
      header = JSON.parse(b64urlDecode(parts[0]));
      payload = JSON.parse(b64urlDecode(parts[1]));
    } catch (e) {
      return { error: "Segments are not valid base64-encoded JSON." };
    }

    const alg = header.alg || "(missing)";
    if (alg === "none" || alg === "None" || alg === "NONE") {
      flags.push({ level: "bad", text: "alg is 'none' — the token is unsigned. This is the classic JWT forgery vulnerability." });
    } else if (WEAK_ALGS[alg] && WEAK_ALGS[alg]) {
      flags.push({ level: "warn", text: WEAK_ALGS[alg] });
    } else if (alg.startsWith("RS") || alg.startsWith("ES") || alg.startsWith("PS")) {
      flags.push({ level: "ok", text: `Asymmetric algorithm (${alg}) — private key stays on the server. Good choice.` });
    }

    if (!("exp" in payload)) {
      flags.push({ level: "bad", text: "No 'exp' (expiry) claim — the token never expires." });
    } else {
      const exp = new Date(payload.exp * 1000);
      const now = new Date();
      const ttlH = Math.round((payload.exp * 1000 - now) / 3600000);
      flags.push({
        level: now > exp ? "warn" : "ok",
        text: now > exp
          ? `Token EXPIRED at ${exp.toISOString()} — but a stolen expired token may still have been replayable before expiry.`
          : `Expires ${exp.toISOString()} (~${ttlH}h from now).` + (ttlH > 24 ? " Consider shorter lifetimes for sensitive operations." : ""),
      });
      if (ttlH > 168) flags.push({ level: "warn", text: "Lifetime longer than 7 days — a stolen token stays usable for a long time." });
    }
    if (!("iat" in payload)) flags.push({ level: "warn", text: "No 'iat' (issued-at) claim — harder to audit token issuance." });

    if (payload.sub !== undefined) flags.push({ level: "ok", text: `Subject claim present ('${payload.sub}').` });
    if (header.kid !== undefined) flags.push({ level: "warn", text: "Header contains 'kid' — depending on the server, this has historically enabled path-traversal/SQLi key-injection attacks." });
    if ("jku" in header || "x5u" in header) flags.push({ level: "bad", text: "Header contains 'jku'/'x5u' — an attacker may point the server at a key they control (key-confusion attack)." });

    return { header, payload, signaturePreview: parts[2] ? parts[2].slice(0, 24) + "…" : "(none)", flags, alg };
  }

  const SAMPLE = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFuZHJpYW4iLCJyb2xlIjoiYWRtaW4iLCJpYXQiOjE1MTYyMzkwMjJ9.dummy_signature_value_here";

  return { analyze, SAMPLE };
})();
