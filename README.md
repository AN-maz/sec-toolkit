# sec-toolkit

**Four everyday security tools that run 100% in your browser.** No accounts, no servers, no telemetry — every calculation happens locally in JavaScript.

🔗 **Live demo: https://an-maz.github.io/sec-toolkit/**

![sec-toolkit preview](docs/preview.png)

## Why client-side matters

Most "security checker" websites send what you paste straight to their servers — which is exactly the wrong move when you're auditing a *password* or a *session token*. sec-toolkit flips that: the page ships once and computes everything locally. Even the breach lookup uses **k-anonymity**: the password is SHA-1 hashed in your browser and only the first **5 characters** of that hash are sent to the Have I Been Pwned API, so the password itself never leaves your machine.

## Tools

### 1. Password Auditor
- Entropy estimation based on the actual character pool used (not naive class-counting)
- Pattern detection: breach-dump passwords, leet-speak substitutions (`p@ssw0rd`), keyboard sequences (`qwerty`, `123`), repeated runs, embedded years
- Live breach check against the [HIBP Pwned Passwords](https://haveibeenpwned.com/Passwords) corpus via k-anonymity
- Concrete, plain-language findings instead of a single opaque score

### 2. JWT Analyzer
- Decodes header + payload locally, pretty-prints claims
- Flags the classics: `alg: none`, missing `exp`, lifetimes > 7 days, `kid` header injection risk, `jku`/`x5u` key-confusion hooks

### 3. URL Inspector
- Heuristic phishing checks, parsed entirely offline: punycode/IDN homoglyphs, brand typosquats (`paypa1-…`), raw-IP hosts, credential injection (`user@host`), abused TLDs, shorteners, deep subdomain chains, redirect-style query lures

### 4. Hash Generator
- SHA-1 / SHA-256 / SHA-384 / SHA-512 via the browser's native Web Crypto API

## Run locally

```bash
git clone https://github.com/AN-maz/sec-toolkit.git
cd sec-toolkit
python3 -m http.server 8000
# open http://localhost:8000
```

No build step, no dependencies, no package manager. It's vanilla HTML/CSS/JS by design.

> Note: serve over HTTP (not `file://`) so the Web Crypto and HIBP fetch calls work.

## Deploy your own

It's a static site — point GitHub Pages (or Netlify/Cloudflare Pages) at the repo root and you're done.

## Tech notes

- **Zero dependencies** — icons are inline SVG (Lucide geometry), the common-password corpus is a plain JS set, and all crypto goes through `window.crypto.subtle`
- Every input is debounced and re-entrant (stale async results are discarded by token)
- Respects `prefers-reduced-motion`

## Disclaimer

Heuristic results are educational signals, not a security verdict. A "clean" URL is not a safe URL, and a "strong" password that you reuse everywhere is still a problem. Use 2FA.
