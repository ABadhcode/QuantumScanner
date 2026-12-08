# Quantum-Readiness Scanner (Demo)

A small Python tool that checks which parts of a website's HTTPS setup would be vulnerable to a future quantum computer, and gives a simple 0-100 risk score.

> **Status:** early demo / work in progress. Built as a first step towards studying post-quantum cryptography (PQC) migration.

## Why this exists

Most of today's internet security relies on RSA and elliptic-curve cryptography (ECC). A large enough quantum computer running **Shor's algorithm** could break both. Attackers can also record encrypted traffic today and decrypt it later ("harvest now, decrypt later").

Before any organisation can migrate to quantum-safe cryptography, it must first **find where RSA/ECC is used**. This tool is a small step towards that.

## What it does

For each website, it reads the public TLS certificate and handshake and reports:

- TLS version and cipher in use
- Certificate public key type and size (RSA-2048, ECC P-256, ...)
- Signature algorithm
- Certificate expiry
- Quantum risk label (HIGH / MEDIUM / LOW) and a 0-100 score
- A suggested next step

Results can be saved to a CSV file for analysis.

## Requirements

- Python 3.9+
- `cryptography` library, version 42 or newer

```bash
pip install cryptography
```

## Usage

Scan one site:

```bash
python quantum_scan.py example.com
```

Scan several sites and save a CSV:

```bash
python quantum_scan.py example.com example.org --csv results.csv
```

Scan a list from a file (one hostname per line, lines starting with `#` are ignored):

```bash
python quantum_scan.py -f sites.txt --csv results.csv
```

Options:

| Option | Meaning |
|---|---|
| `-f, --file` | Text file with one hostname per line |
| `--csv` | Save results to a CSV file |
| `--port` | Port to connect to (default 443) |
| `--delay` | Seconds to wait between sites (default 1.0) |

## Example output

```
Host: localhost
  TLS version        : TLSv1.3
  Cipher             : TLS_AES_256_GCM_SHA384  [LOW] 256-bit symmetric key stays safe against Grover
  Certificate key    : RSA-2048  [HIGH] Shor's algorithm breaks RSA
  Signature algorithm: sha256WithRSAEncryption
  QUANTUM RISK SCORE : 85/100  (HIGH)
```

## How the score works (simple version)

| Factor | Points |
|---|---|
| Certificate uses RSA / ECC (breakable by Shor) | +60 |
| Classical key exchange assumed (harvest-now-decrypt-later) | +25 |
| 128-bit symmetric cipher (weakened by Grover) | +10 |
| TLS 1.2 or older | +5 |

The score is a rough teaching aid, not an official standard. Today almost every site will score high because almost every site still uses classical cryptography.

## Limitations

- **Hybrid PQC key exchange is not detected.** Python's `ssl` module does not expose the negotiated key exchange group (for example X25519MLKEM768), so the tool assumes classical key exchange. Detecting this needs OpenSSL 3.5+ or a tool like `sslyze`. This is the planned next step.
- Only HTTPS (port 443) is scanned. SSH, VPN, code and config scanning are not included yet.
- The scoring model is simple and does not yet consider how long the data must stay secret or how exposed the system is.
- If a site uses a certificate type the library cannot parse (for example a future PQC certificate), it is reported as "unparsed".

## Ethics and safe use

- Only reads **public information** that any browser sees (certificate and handshake).
- No attacks, no vulnerability testing, no login attempts.
- Rate-limited by default (1 request per second). Please keep it that way.
- Scan only public websites, and be considerate with large lists.

## Roadmap

- [ ] Detect hybrid PQC key exchange (X25519+ML-KEM)
- [ ] Improve the risk score (data lifetime, exposure)
- [ ] Scan source code for RSA/ECC library calls
- [ ] Generate an HTML/PDF report
- [ ] Run a survey on a larger set of public websites and analyse the results
- [ ] Validate results against `sslyze` / `testssl.sh`

## Author

Arnav Badhan, B.Tech Computer Engineering, Pimpri Chinchwad College of Engineering (PCCoE), Pune.

## Disclaimer

Educational project. Results are indicative and should not be used as a formal security audit.
