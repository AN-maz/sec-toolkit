// Password Auditor: entropy + pattern analysis, k-anonymity breach check via HIBP.
window.PasswordTool = (() => {
  const CHARSETS = [
    { re: /[a-z]/g, size: 26 },
    { re: /[A-Z]/g, size: 26 },
    { re: /[0-9]/g, size: 10 },
    { re: /[^a-zA-Z0-9]/g, size: 33 },
  ];

  const SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiopasdfghjklzxcvbnm",
  ];

  function analyze(pw) {
    const findings = [];
    if (!pw) return { entropy: 0, score: 0, findings: [], poolSize: 0, length: 0 };

    let poolSize = 0;
    for (const cs of CHARSETS) if (cs.re.test(pw)) poolSize += cs.size;

    const lower = pw.toLowerCase();
    if (window.COMMON_PASSWORDS.has(lower)) {
      findings.push({ level: "bad", text: "This password appears in public breach dumps — it would fall in seconds." });
      poolSize = Math.min(poolSize, 26); // attacker only needs a tiny candidate list
    }

    // sequences (abc, 123, qwerty runs of 3+)
    for (const seq of SEQUENCES) {
      for (let i = 0; i + 2 < seq.length; i++) {
        const run = seq.slice(i, i + 3);
        if (lower.includes(run) || lower.includes([...run].reverse().join(""))) {
          findings.push({ level: "warn", text: `Contains a keyboard/character sequence ("${run}…"). Attackers try these first.` });
          poolSize = Math.max(poolSize - 10, 10);
          break;
        }
      }
    }

    // repetition (aaa, 111)
    if (/(.)\1{2,}/.test(pw)) {
      findings.push({ level: "warn", text: "Repeated characters detected — repeated runs add almost no entropy." });
    }

    // leet substitutions
    if (/[0@]/.test(pw.replace(/[^\d@]/g, "")) && /o|a|e|s|i/i.test(pw) === false) { /* noop */ }
    const deLeet = lower.replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "e")
      .replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t").replace(/@/g, "a").replace(/\$/g, "s");
    if (deLeet !== lower && window.COMMON_PASSWORDS.has(deLeet)) {
      findings.push({ level: "bad", text: "Leet-speak substitutions of a common password don't help — cracking rules undo them automatically." });
      poolSize = Math.min(poolSize, 40);
    }

    // dates / years
    if (/(19|20)\d{2}/.test(pw)) {
      findings.push({ level: "warn", text: "Looks like it contains a year — years are the first thing appended in dictionary attacks." });
    }

    if (pw.length < 12) {
      findings.push({ level: pw.length < 8 ? "bad" : "warn", text: `Only ${pw.length} characters. Length beats complexity: each extra character multiplies the search space.` });
    } else {
      findings.push({ level: "ok", text: `Good length (${pw.length} chars) — length is the single strongest predictor of resistance to brute force.` });
    }
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) findings.push({ level: "ok", text: "Mixed case adds character variety." });
    if (/[^a-zA-Z0-9]/.test(pw)) findings.push({ level: "ok", text: "Special characters expand the alphabet pool." });

    // entropy: dedupe per-character-class estimates penalized by findings
    const entropy = Math.round(pw.length * Math.log2(Math.max(poolSize, 2)) * 10) / 10;
    const score = entropy >= 100 ? 5 : entropy >= 75 ? 4 : entropy >= 55 ? 3 : entropy >= 35 ? 2 : 1;
    return { entropy, score, findings, poolSize, length: pw.length };
  }

  // HIBP k-anonymity: hash client-side, send only first 5 hex chars.
  async function checkBreach(pw) {
    try {
      const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(pw));
      const hex = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
      const prefix = hex.slice(0, 5), suffix = hex.slice(5);
      const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
      if (!res.ok) return null;
      const text = await res.text();
      for (const line of text.split("\n")) {
        const [sfx, count] = line.trim().split(":");
        if (sfx === suffix) return parseInt(count, 10);
      }
      return 0;
    } catch (e) {
      return null;
    }
  }

  const SCORE_LABELS = { 1: "Very weak", 2: "Weak", 3: "Fair", 4: "Strong", 5: "Excellent" };
  const SCORE_COLORS = { 1: "#f85149", 2: "#f85149", 3: "#d29922", 4: "#3fb27f", 5: "#3fb27f" };

  return { analyze, checkBreach, SCORE_LABELS, SCORE_COLORS };
})();
