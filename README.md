# Oracle Always Free ARM64 Hunter (GitHub Actions)

Runs VM.Standard.A1.Flex (4 OCPU / 24 GB RAM / 60 GB) Always Free provisioning on Oracle Cloud (p-singapore-1) via GitHub Actions every 10 minutes (3 polite attempts spaced 135s apart, zero 429 throttling).

- **100% Free:** Dedicated Public repo has unlimited free GitHub Actions minutes; zero secrets are committed in git.
- **Auto-Stop + Email Alert:** Once provisioned, automatically opens a GitHub Issue (triggering GitHub's native email notification without exposing your IP) and disables its own workflow.

## Required Repository Secrets (Settings -> Secrets and variables -> Actions)

| Secret name | Value source |
| --- | --- |
| OCI_USER | user=... from .secrets/oci_config |
| OCI_FINGERPRINT | ingerprint=... from .secrets/oci_config |
| OCI_TENANCY | 	enancy=... from .secrets/oci_config |
| OCI_REGION | p-singapore-1 |
| OCI_PRIVATE_KEY | Full contents of .secrets/oci_api_key.pem |
| SSH_PUBLIC_KEY | Contents of .secrets/oracle_hindsight_ed25519.pub (public key ONLY — private key stays on your PC) |

## Quick Test
Go to **Actions -> Oracle Always Free ARM64 Hunter -> Run workflow**, check **dry_run = true**, and click **Run workflow**.
