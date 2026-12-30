# DocForge — Blind Out-of-Band XXE

A deliberately vulnerable **Docker CTF lab** teaching XML External Entity (XXE)
injection — specifically the hard cases: **blind**, **out-of-band**, and
**error-based** exfiltration. The target is *DocForge*, an ordinary-looking
document-conversion SaaS that parses uploaded XML/SVG with libxml and never
disables external entities.

> ⚠️ **Vulnerable by design.** Run only on an isolated lab network. Out-of-band
> XXE requires the target to reach your callback server, so this lab is not
> air-gapped — keep it off any production or internet-facing network.

---

## About

DocForge accepts an XML or SVG upload, validates and "converts" it, and returns a
processing report. The parser (`DOMDocument::loadXML` with `LIBXML_NOENT |
LIBXML_DTDLOAD`) resolves external entities and external DTDs. But the response is
**blind** — it returns only document metadata (root element, element count), never
the parsed content — so classic `<r>&xxe;</r>` reflection does **not** work. You
will need out-of-band and error-based channels.

## The challenge

1. **Confirm & exfiltrate (OOB).** Prove the blind XXE by making DocForge call
   back to a server you control, then exfiltrate **`/etc/passwd`** out-of-band
   (interactsh or the bundled collector).
2. **Discover the flag's location.** The flag lives at a **non-standard path**
   that isn't guessable. Read **`/proc/self/environ`** via XXE to find the
   `FLAG_PATH` environment variable. (Hint: that file has bytes that break a
   naive file read — you'll need a filter.)
3. **Read the flag (error-based).** The flag is a **multi-line** file. Use an
   **error-based** XXE technique to read it — the content comes back in DocForge's
   parser diagnostics.

Flag format: `CMC{...}`

## Deploy

```bash
docker compose up -d --build
# DocForge is now at:  http://localhost:8080
```

Change the flag per cohort via `build.args.FLAG` in `docker-compose.yml`
(or `docker compose build --build-arg FLAG='CMC{...}'`), then rebuild.

## Attacker setup

Out-of-band XXE needs a callback server. Use **interactsh**, or the bundled
helper:

```bash
cd attacker
python3 collector.py --host host.docker.internal --port 9095
```

See `attacker/README.md` for the ready-made DTDs and payloads.

## The endpoint

| Method | Path                | Purpose                                   |
|--------|---------------------|-------------------------------------------|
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
  environ discovery, error-based flag) against a live instance.
- `docs/SOLUTION.md` has the full solution and the flag path.

## Difficulty

Advanced. Assumes familiarity with XML/DTDs, HTTP, and a callback collector.
Teaches: external entities, parameter entities, out-of-band vs error-based
channels, `php://filter` for binary/NUL files, and why "it doesn't echo anything"
is not a defence against XXE.

## Remediation (summary)

Disable external entity and DTD loading in the parser (don't pass `LIBXML_NOENT` /
`LIBXML_DTDLOAD`; on modern libxml2 external entities are off by default — keep
them off). Reject DOCTYPE declarations outright for untrusted input, prefer a
hardened/standards parser, and never return raw parser errors to the client.

## Security & legal

Intended solely for authorised, offline cybersecurity education. Intentionally
insecure. Do not deploy where you don't control the network, and only use these
techniques against systems you are explicitly authorised to test.
