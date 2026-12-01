// Hash Generator: Web Crypto only.
window.HashTool = (() => {
  const ALGOS = ["SHA-1", "SHA-256", "SHA-384", "SHA-512"];

  async function hashes(text) {
    const data = new TextEncoder().encode(text);
    const out = {};
    for (const a of ALGOS) {
      const buf = await crypto.subtle.digest(a, data);
      out[a] = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
    }
    return out;
  }

  return { hashes, ALGOS };
})();
