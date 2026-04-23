# registry-loot

> Enumerate and loot an unauthenticated Docker Registry (v2) — pull every image, unpack every layer, and hunt for secrets in one shot.

A single-file Bash script for authorized penetration testing and red team work. No external tooling beyond `curl`, `tar`, and `python3` — drop it on any Linux box (including a minimal Kali container) and run.

> [!CAUTION]
> **For authorized security testing only.** Enumerating a Docker Registry you do not own or have written permission to test may violate computer-misuse laws in your jurisdiction. You are responsible for ensuring you have explicit authorization before running this against any target.

---

## What it does

Misconfigured Docker Registries are common on internal networks and cloud VPCs — often left open on port 5000 with no auth. When you find one, the interesting bit isn't the image list, it's what's baked *inside* the images: `.env` files, cloud keys, SSH keys, kubeconfigs, database URLs, and JWTs that engineers committed into layers "just for testing".

`registry-loot.sh` automates the full chain:

1. **Probes** `/v2/` and confirms it's a registry (checks `Docker-Distribution-API-Version` header, auth posture).
2. **Enumerates** the catalog via `/v2/_catalog` and every tag via `/v2/<image>/tags/list`.
3. **Resolves** multi-arch manifest lists, preferring `linux/amd64` → `linux/arm64` → first available.
4. **Pulls** each image's config blob and every layer blob, with a per-blob size cap to protect your disk.
5. **Unpacks** layers (gzip, zstd, plain tar) into a merged rootfs per image.
6. **Hunts** for secrets across:
   - Image config (`Env`, `Cmd`, `Entrypoint`, `Labels`, build history).
   - High-value filenames (`.env`, `id_rsa`, `*.pem`, `kubeconfig`, `credentials`, `*.tfstate`, `wp-config.php`, `application.yml`, `appsettings.json`, and ~20 more).
   - Sensitive directories (`.aws`, `.kube`, `.ssh`, `.docker`, `.gnupg`, `.azure`, `.git`).
   - Regex patterns for AWS keys (`AKIA…`, `ASIA…`), GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Slack tokens (`xox[baprs]-`), Stripe (`sk_live_`, `sk_test_`), Google API (`AIza…`), JWTs, PEM headers, and DB connection strings (Mongo, Postgres, MySQL, Redis).
7. **Reports** per-image findings in `findings/<image>.txt` and highlights likely-juicy images in the live console with `[HIT]`.

---

## Requirements

- `bash` 4+
- `curl`
- `tar`, `gzip`
- `python3` (stdlib only — no pip packages)
- `file`, `find`, `grep`
- `zstd` *(optional — only needed if the target registry serves zstd-compressed layers)*

Tested on Kali Linux (ARM64 + x86_64), Ubuntu 22.04+, and Alpine via busybox coreutils.

---

## Install

```bash
git clone https://github.com/PT-Faisal/registry-loot.git
cd registry-loot
chmod +x registry-loot.sh
```

Or grab the single file:

```bash
curl -O https://raw.githubusercontent.com/PT-Faisal/registry-loot/main/registry-loot.sh
chmod +x registry-loot.sh
```

---

## Usage

```
./registry-loot.sh <target>:<port> [--https] [--out DIR] [--max-size-mb N]
```

| Flag | Description | Default |
|---|---|---|
| `<target>:<port>` | Registry host and port (positional, required) | — |
| `--https` | Use HTTPS instead of HTTP | HTTP |
| `--out DIR` | Output directory | `./registry-loot-<timestamp>` |
| `--max-size-mb N` | Skip individual blobs larger than N MB | `500` |
| `-h`, `--help` | Show help | — |

### Examples

```bash
# Internal network discovery — plain HTTP registry on default port
./registry-loot.sh 10.0.0.5:5000

# HTTPS registry with self-signed cert, custom output path
./registry-loot.sh registry.internal.corp:443 --https --out /tmp/loot

# Be conservative on disk — skip anything over 100 MB
./registry-loot.sh 192.168.1.50:5000 --max-size-mb 100
```

---

## Output structure

```
registry-loot-20260423-142301/
├── catalog/
│   ├── catalog.json          # raw /v2/_catalog response
│   ├── images.txt            # one repository per line
│   └── refs.txt              # one image:tag per line
├── manifests/
│   └── <image>__<tag>.json   # resolved manifests (platform-specific)
├── blobs/
│   └── <image>__<tag>.config.json   # image config (env, labels, history)
├── unpacked/
│   └── <image>__<tag>/       # merged filesystem from all layers
└── findings/
    └── <image>__<tag>.txt    # per-image secret-hunt report
```

### Quick triage after a run

```bash
# Grep across every findings report
grep -l 'AKIA\|ghp_\|BEGIN RSA\|password' registry-loot-*/findings/*.txt

# Find every .env / SSH key / kubeconfig across every image
find registry-loot-*/unpacked -name '.env*' -o -name 'id_rsa' -o -path '*/.kube/*'

# Which images had the most hits?
wc -l registry-loot-*/findings/*.txt | sort -rn | head -20
```

---

## Notes & caveats

- **Disk usage.** A registry with 50 mid-size images can easily produce 5–20 GB of unpacked content. The script deletes layer blobs after extraction to save space, but the unpacked rootfs stays. Use `--max-size-mb` aggressively on thin boxes.
- **Tar extraction.** Layers are extracted with standard `tar`. Malicious images could theoretically include path-traversal entries; run this inside a VM or container if you're testing a registry you don't fully trust.
- **Multi-arch.** Prefers `linux/amd64`, falls back to `linux/arm64`, then the first manifest in the index. If your target runs something exotic (ppc64le, s390x), edit the selector in `fetch_and_unpack`.
- **Rate & timeouts.** Per-request `--max-time 60`. Sequential — no parallelism. For very large registries, wrap in `xargs -P` over `refs.txt` at your own risk.
- **Auth-gated catalogs.** If `/v2/_catalog` returns auth challenges or an empty list, the script exits early. For auth-gated registries, front this with a mitmproxy addon that injects `Authorization:` or add a `--bearer` flag (PR welcome).
- **False positives.** The regex hunt is broad on purpose. Always review findings by hand before reporting.

---

## Related tools

- [`trivy`](https://github.com/aquasecurity/trivy) — image CVE scanner, also reads unauth registries but doesn't hunt secrets in layer content.
- [`grype`](https://github.com/anchore/grype) — similar.
- [`trufflehog`](https://github.com/trufflesecurity/trufflehog) — deep secret scanner; point it at `unpacked/` after a run for a stronger second pass.
- [`gitleaks`](https://github.com/gitleaks/gitleaks) — same idea, fewer detectors, faster.

`registry-loot.sh` is intentionally narrow: it does the registry-walking part well and leaves heavy secret scanning to specialists. Chaining it with `trufflehog filesystem registry-loot-*/unpacked/` is a solid workflow.

---

## Contributing

PRs welcome. Useful directions:

- Bearer token / basic auth support (`--bearer`, `--user`)
- Parallel image pulls with a worker pool
- Additional regex detectors (Azure keys, GCP service accounts, HashiCorp Vault tokens)
- JSON output mode for tooling integration
- Docker Hub / ECR / GCR / ACR adapters (different auth flows)

Please keep the single-file, zero-dependency-beyond-coreutils ethos.

---

## License

MIT — see [`LICENSE`](LICENSE).

---

## Disclaimer

This tool is provided for educational purposes and authorized security assessments. The author is not responsible for misuse. Using this against systems you do not have explicit permission to test is illegal in most jurisdictions.
