# DocForge — Blind Out-of-Band XXE

A deliberately vulnerable **Docker CTF lab** teaching XML External Entity (XXE)
injection in its harder forms: **blind**, **out-of-band (OOB)**, and
**error-based** exfiltration. The target is *DocForge*, an ordinary-looking
document-conversion SaaS that parses uploaded XML/SVG with libxml and never
disables external entities.

> ⚠️ **Vulnerable by design.** Run only on an isolated lab network. Out-of-band
> XXE requires the target to reach your callback server, so this lab is not
> air-gapped — keep it off any production or internet-facing network.

![Difficulty](https://img.shields.io/badge/difficulty-advanced-red)
![Category](https://img.shields.io/badge/category-web%20%7C%20XXE-blue)
![CWE](https://img.shields.io/badge/CWE--611-XML%20external%20entity-red)
![Stack](https://img.shields.io/badge/stack-PHP%208.3%20%7C%20libxml-777bb4)
![Docker](https://img.shields.io/badge/deploy-docker%20compose-2496ed)
![License](https://img.shields.io/badge/license-educational%20use-lightgrey)

---

## About

DocForge accepts an XML or SVG upload, "converts" it, and returns a processing
report. The parser (`DOMDocument::loadXML` with `LIBXML_NOENT | LIBXML_DTDLOAD`)
resolves external entities and external DTDs. But the response is **blind** — it
returns only document metadata (root element, element count), never the parsed
content — so classic `<r>&xxe;</r>` reflection does **not** work. You'll need
out-of-band and error-based channels.

## The challenge

1. **Confirm & exfiltrate (OOB).** Prove the blind XXE by making DocForge call
   back to a server you control, then exfiltrate **`/etc/passwd`** out-of-band
   (interactsh or the bundled collector).
2. **Discover the flag's location.** The flag lives at a **non-standard path**
   that isn't guessable. Read **`/proc/self/environ`** via XXE to find the
   `FLAG_PATH` environment variable. (That file has bytes that break a naive
   file read — you'll need a filter.)
3. **Read the flag (error-based).** The flag is a **multi-line** file. Use an
   **error-based** XXE technique to read it — the content comes back inside
   DocForge's parser diagnostics.

Flag format: `CMC{...}`

## What you'll learn

- How XML general/parameter entities and external DTDs lead to file read, SSRF
  and out-of-band exfiltration
- Out-of-band vs error-based channels when a response is blind
- Using `php://filter` base64 to exfiltrate **multi-line and NUL-containing**
  files (`/etc/passwd`, `/proc/self/environ`)
- Discovering a secret path from the process environment, then reading it
- Why "it doesn't echo anything" is not a defence against XXE

## Deploy

```bash
git clone https://github.com/<your-org>/docforge-xxe-lab.git
cd docforge-xxe-lab
docker compose up -d --build
```

Then open: **http://localhost:8080**

Change the flag per cohort via `build.args.FLAG` in `docker-compose.yml`
(or `docker compose build --build-arg FLAG='CMC{...}'`), then rebuild. The flag
is baked onto a non-standard filesystem path; its location is exposed in
`FLAG_PATH` (discoverable via `/proc/self/environ`), not returned by any endpoint.

## Attacker setup

Out-of-band XXE needs a callback server. Use **interactsh**, or the bundled helper:

```bash
cd attacker
python3 collector.py --host host.docker.internal --port 9095
```

It serves the malicious DTDs and decodes callbacks. See `attacker/README.md` for
the ready-made payloads.

## The endpoint

| Method | Path                | Purpose                                        |
|--------|---------------------|------------------------------------------------|
| `POST` | `/api/convert.php`  | Parses an XML/SVG document — the attack surface |

Send the document as a file upload (`document`) or as the raw request body. The
JSON response includes a `warnings` array of parser diagnostics — worth watching.

## Project structure

```
docforge-xxe-lab/
├── docker-compose.yml
├── Dockerfile
├── www/                      # the vulnerable PHP application
│   ├── index.html
│   ├── api/convert.php
│   └── assets/
├── attacker/                 # your OOB tooling
│   ├── collector.py          # self-hosted DTD server + callback sink
│   ├── dtd/                  # ready-made DTD templates
│   └── README.md
├── tests/verify.py           # instructor: full-chain verification
├── docs/SOLUTION.md          # instructor: full walkthrough (SPOILERS)
└── README.md
```

## For instructors

- `tests/verify.py` runs the whole chain (blind check, OOB `/etc/passwd`,
  environ discovery, error-based flag) against a live instance:
  `python3 tests/verify.py http://localhost:8080 host.docker.internal`.
- `docs/SOLUTION.md` has the full walkthrough and the flag path.

> **Note on the runtime:** the web process runs directly as `www-data` via the
> PHP built-in server (not Apache/php-fpm). This is deliberate — a server that
> starts as root and drops privileges can no longer read its own
> `/proc/self/environ` (the kernel clears the process "dumpable" flag on
> `setuid`), which would break the path-discovery step. This is itself a useful
> teaching point.

## Remediation (summary)

Disable external entity and DTD loading for untrusted XML (don't pass
`LIBXML_NOENT` / `LIBXML_DTDLOAD`; set `LIBXML_NONET`), reject `DOCTYPE`
declarations outright, prefer DTD-free schema-validated formats (JSON), and never
return raw parser errors to clients.

## Security & legal

Intended **solely** for authorised, offline cybersecurity education and training.
Intentionally insecure. Do not deploy it on any network you don't fully control,
and only use these techniques against systems you are explicitly authorised to
test. The authors accept no liability for misuse.

## License

Released for educational use. See `LICENSE`.
