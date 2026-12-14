"""Oracle Cloud Always Free ARM64 (VM.Standard.A1.Flex) polite auto-provisioner.

Retries launching an Always Free Ubuntu 24.04 ARM64 instance in the configured OCI
region (e.g. ap-singapore-1) when Oracle reports "Out of host capacity", without
ever exceeding Always Free quotas.

Key safety guarantees:
  - Hard-enforces Always Free caps (<= 4 OCPU, <= 24 GB RAM, <= 200 GB boot volume).
  - Idempotent: reuses an existing instance with the same display_name if present.
  - Polite backoff on 500 Out of capacity (~75-95s) and 429 TooManyRequests (~180-225s).
  - Auto-generates local Ed25519 SSH keypair inside gitignored .secrets/ if missing.
  - Auto-opens TCP 80 and 443 on the subnet's Security List once ready.
  - Supports --dry-run to validate OCI auth, VCN/subnet, and Ubuntu ARM64 image lookup.
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import random
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

REPO_ROOT = Path(__file__).resolve().parent.parent
SECRETS_DIR = REPO_ROOT / ".secrets"
DEFAULT_CONFIG_PATH = SECRETS_DIR / "oci_config"
DEFAULT_SSH_KEY_PATH = SECRETS_DIR / "oracle_hindsight_ed25519"
DEFAULT_OUTPUT_JSON = SECRETS_DIR / "oracle_instance.json"
DEFAULT_LOG_PATH = SECRETS_DIR / "oracle_hunt.log"

ALWAYS_FREE_SHAPE = "VM.Standard.A1.Flex"
MAX_FREE_OCPUS = 4.0
MAX_FREE_MEMORY_GB = 24.0
MAX_FREE_BOOT_VOLUME_GB = 200
MIN_FREE_BOOT_VOLUME_GB = 50
ACTIVE_LIFECYCLE_STATES = {"PROVISIONING", "STARTING", "RUNNING", "STOPPING", "STOPPED"}

logger = logging.getLogger("oracle_hunt_arm")


@dataclass(frozen=True)
class HuntSpec:
    display_name: str = "hindsight-vn-backend"
    ocpus: float = 2.0
    memory_in_gbs: float = 12.0
    size_ladder: tuple[tuple[float, float], ...] = ()
    boot_volume_size_in_gbs: int = 60
    vcn_name: str = "hindsight-vcn"
    operating_system: str = "Canonical Ubuntu"
    operating_system_version: str = "24.04"
    interval_seconds: int = 75
    max_attempts: int = 0  # 0 = unlimited until interrupted or provisioned
    open_web_ports: bool = True
    auto_deploy: bool = False
    exit_zero_on_capacity: bool = False

    def effective_size_ladder(self) -> tuple[tuple[float, float], ...]:
        return self.size_ladder if self.size_ladder else ((self.ocpus, self.memory_in_gbs),)


def parse_size_ladder(raw: str | None) -> tuple[tuple[float, float], ...]:
    """Parse '4:24,2:12' into ((4.0, 24.0), (2.0, 12.0))."""
    text = (raw or "").strip()
    if not text:
        return ()
    pairs: list[tuple[float, float]] = []
    for item in text.split(","):
        part = item.strip()
        if not part:
            continue
        if ":" not in part:
            raise ValueError(f"Invalid size_ladder entry '{part}'; expected '<ocpus>:<ram_gb>'.")
        c_str, m_str = part.split(":", 1)
        pairs.append((float(c_str.strip()), float(m_str.strip())))
    return tuple(pairs)


def validate_always_free_spec(spec: HuntSpec) -> None:
    """Refuse any parameters that could exceed Oracle Always Free ARM64 limits."""
    for ocpus, memory_in_gbs in spec.effective_size_ladder():
        if ocpus < 1.0 or ocpus > MAX_FREE_OCPUS:
            raise ValueError(
                f"ocpus={ocpus} exceeds Always Free range [1, {MAX_FREE_OCPUS}]."
            )
        if memory_in_gbs < 1.0 or memory_in_gbs > MAX_FREE_MEMORY_GB:
            raise ValueError(
                f"memory_in_gbs={memory_in_gbs} exceeds Always Free range [1, {MAX_FREE_MEMORY_GB}]."
            )
        if memory_in_gbs > ocpus * 6.0:
            raise ValueError(
                f"memory_in_gbs={memory_in_gbs} exceeds OCI A1.Flex ratio (max 6 GB per OCPU)."
            )
    if (
        spec.boot_volume_size_in_gbs < MIN_FREE_BOOT_VOLUME_GB
        or spec.boot_volume_size_in_gbs > MAX_FREE_BOOT_VOLUME_GB
    ):
        raise ValueError(
            f"boot_volume_size_in_gbs={spec.boot_volume_size_in_gbs} must be in "
            f"[{MIN_FREE_BOOT_VOLUME_GB}, {MAX_FREE_BOOT_VOLUME_GB}] GB for Always Free."
        )
    if spec.interval_seconds < 30:
        raise ValueError(
            f"interval_seconds={spec.interval_seconds} is too aggressive; minimum is 30s."
        )


def classify_oci_error(
    status: int | None,
    code: str | None,
    message: str | None,
) -> tuple[str, int]:
    """Classify an OCI API error into (category, recommended_wait_seconds).

    Categories:
      - 'retry_capacity': Out of capacity / 500 / 503 transient host shortage.
      - 'retry_throttled': 429 TooManyRequests (requires longer polite backoff).
      - 'retry_network': Transient network/timeout issue.
      - 'fatal_limit': Quota / LimitExceeded (stop immediately).
      - 'fatal_auth': 401/403 authentication or authorization failure (stop immediately).
      - 'fatal_other': Unexpected client error (e.g. 400 InvalidParameter).
    """
    code_l = (code or "").strip().lower()
    msg_l = (message or "").strip().lower()

    if status in (401, 403) or code_l in {"notauthenticated", "notauthorizedornotfound"}:
        return ("fatal_auth", 0)

    if code_l == "limitexceeded" or "limit exceeded" in msg_l or "service limit" in msg_l:
        return ("fatal_limit", 0)

    if status == 429 or code_l == "toomanyrequests" or "too many requests" in msg_l:
        return ("retry_throttled", 180)

    if (
        "out of host capacity" in msg_l
        or "out of capacity" in msg_l
        or status in (500, 502, 503, 504)
        or code_l in {"internalerror", "serviceunavailable"}
    ):
        return ("retry_capacity", 75)

    if status is None:
        return ("retry_network", 60)

    return ("fatal_other", 0)


def ensure_ssh_keypair(private_key_path: Path) -> tuple[Path, str]:
    """Load an existing SSH keypair or generate an Ed25519 pair in .secrets/."""
    private_key_path = private_key_path.resolve()
    public_key_path = private_key_path.with_suffix(private_key_path.suffix + ".pub")
    private_key_path.parent.mkdir(parents=True, exist_ok=True)

    if private_key_path.exists() and public_key_path.exists():
        pub_text = public_key_path.read_text(encoding="utf-8").strip()
        if pub_text:
            return private_key_path, pub_text

    if private_key_path.exists() and not public_key_path.exists():
        raw = private_key_path.read_bytes()
        loaded = serialization.load_pem_private_key(raw, password=None)
        pub_bytes = loaded.public_key().public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        )
        pub_text = pub_bytes.decode("utf-8").strip() + " hindsight-vn-oracle"
        public_key_path.write_text(pub_text + "\n", encoding="utf-8")
        return private_key_path, pub_text

    key = ed25519.Ed25519PrivateKey.generate()
    priv_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = key.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    )
    pub_text = pub_bytes.decode("utf-8").strip() + " hindsight-vn-oracle"

    private_key_path.write_bytes(priv_bytes)
    try:
        os.chmod(private_key_path, 0o600)
    except OSError:
        pass
    public_key_path.write_text(pub_text + "\n", encoding="utf-8")
    return private_key_path, pub_text


def missing_tcp_ingress_ports(
    existing_rules: list[Any],
    required_ports: tuple[int, ...] = (80, 443),
) -> list[int]:
    """Return which TCP ports from required_ports lack a 0.0.0.0/0 ingress rule."""
    covered: set[int] = set()
    for rule in existing_rules:
        protocol = str(getattr(rule, "protocol", "") or "")
        source = str(getattr(rule, "source", "") or "")
        if source != "0.0.0.0/0":
            continue
        if protocol == "all":
            return []
        if protocol != "6":  # TCP
            continue
        tcp_opts = getattr(rule, "tcp_options", None)
        dst_range = getattr(tcp_opts, "destination_port_range", None) if tcp_opts else None
        if dst_range is None:
            # All TCP ports open
            return []
        p_min = int(getattr(dst_range, "min", -1))
        p_max = int(getattr(dst_range, "max", -1))
        for port in required_ports:
            if p_min <= port <= p_max:
                covered.add(port)
    return [port for port in required_ports if port not in covered]


def load_oci_config_from_env(env: dict[str, str] | None = None) -> dict[str, Any] | None:
    """Build an in-memory OCI config dict from environment variables (e.g. GitHub Secrets).

    Returns None when OCI_USER / OCI_TENANCY are not set so callers can fall back
    to the local config file.
    """
    source = os.environ if env is None else env
    user = (source.get("OCI_USER") or "").strip()
    fingerprint = (source.get("OCI_FINGERPRINT") or "").strip()
    tenancy = (source.get("OCI_TENANCY") or "").strip()
    region = (source.get("OCI_REGION") or "").strip()
    key_raw = (source.get("OCI_PRIVATE_KEY") or "").strip()
    key_b64 = (source.get("OCI_PRIVATE_KEY_B64") or "").strip()

    if not any([user, fingerprint, tenancy, region, key_raw, key_b64]):
        return None

    key_content = key_raw
    if not key_content and key_b64:
        key_content = base64.b64decode(key_b64).decode("utf-8").strip()
    if "\\n" in key_content and "\n" not in key_content:
        key_content = key_content.replace("\\n", "\n")

    missing = [
        name
        for name, val in [
            ("OCI_USER", user),
            ("OCI_FINGERPRINT", fingerprint),
            ("OCI_TENANCY", tenancy),
            ("OCI_REGION", region),
            ("OCI_PRIVATE_KEY / OCI_PRIVATE_KEY_B64", key_content),
        ]
        if not val
    ]
    if missing:
        raise ValueError(
            f"Incomplete OCI environment configuration; missing: {', '.join(missing)}"
        )

    cfg: dict[str, Any] = {
        "user": user,
        "fingerprint": fingerprint,
        "tenancy": tenancy,
        "region": region,
        "key_content": key_content,
    }
    pass_phrase = (source.get("OCI_PASS_PHRASE") or "").strip()
    if pass_phrase:
        cfg["pass_phrase"] = pass_phrase
    return cfg


def resolve_ssh_public_key(
    private_key_path: Path, env: dict[str, str] | None = None
) -> tuple[Path | None, str]:
    """Use SSH_PUBLIC_KEY env var when present (CI/GitHub Actions), else local keypair."""
    source = os.environ if env is None else env
    env_pub = (source.get("SSH_PUBLIC_KEY") or "").strip()
    if env_pub:
        return None, env_pub
    return ensure_ssh_keypair(private_key_path)


def write_github_outputs(values: dict[str, str], env: dict[str, str] | None = None) -> None:
    """Append key=value pairs to GITHUB_OUTPUT when running in GitHub Actions."""
    source = os.environ if env is None else env
    out_file = (source.get("GITHUB_OUTPUT") or "").strip()
    if not out_file:
        return
    with open(out_file, "a", encoding="utf-8") as fh:
        for k, v in values.items():
            clean_v = str(v).replace("\r", "").replace("\n", " ")
            fh.write(f"{k}={clean_v}\n")


def load_oci_config(config_path: Path, profile: str = "DEFAULT") -> dict[str, Any]:
    import oci

    env_cfg = load_oci_config_from_env()
    if env_cfg is not None:
        oci.config.validate_config(env_cfg)
        return env_cfg

    if not config_path.exists():
        raise FileNotFoundError(
            f"OCI config not found at {config_path} and OCI_* env vars are not set. "
            "Create an OCI API Key in Oracle Cloud Console and save config there."
        )
    cfg = oci.config.from_file(file_location=str(config_path), profile_name=profile)
    oci.config.validate_config(cfg)
    return cfg


def discover_public_subnet(
    vnet_client: Any,
    compartment_id: str,
    preferred_vcn_name: str = "hindsight-vcn",
) -> tuple[Any, Any]:
    """Find an existing public subnet (preferring hindsight-vcn), or fail clearly."""
    vcns = vnet_client.list_vcns(compartment_id=compartment_id).data
    active_vcns = [v for v in vcns if getattr(v, "lifecycle_state", "") == "AVAILABLE"]
    active_vcns.sort(
        key=lambda v: (0 if getattr(v, "display_name", "") == preferred_vcn_name else 1)
    )

    for vcn in active_vcns:
        subnets = vnet_client.list_subnets(
            compartment_id=compartment_id, vcn_id=vcn.id
        ).data
        public_subnets = [
            s
            for s in subnets
            if getattr(s, "lifecycle_state", "") == "AVAILABLE"
            and not bool(getattr(s, "prohibit_public_ip_on_vnic", False))
        ]
        if public_subnets:
            return vcn, public_subnets[0]

    raise RuntimeError(
        "No AVAILABLE public subnet found in compartment. "
        "Please create a VCN with a public subnet first (e.g. hindsight-vcn)."
    )


def discover_ubuntu_arm_image(
    compute_client: Any,
    compartment_id: str,
    operating_system: str = "Canonical Ubuntu",
    operating_system_version: str = "24.04",
) -> Any:
    """Find the newest Canonical Ubuntu aarch64 image for VM.Standard.A1.Flex."""
    images = compute_client.list_images(
        compartment_id=compartment_id,
        operating_system=operating_system,
        operating_system_version=operating_system_version,
        shape=ALWAYS_FREE_SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data
    non_minimal = [
        img
        for img in images
        if "minimal" not in (getattr(img, "display_name", "") or "").lower()
    ]
    candidates = non_minimal or list(images)
    if not candidates:
        raise RuntimeError(
            f"No {operating_system} {operating_system_version} image found for {ALWAYS_FREE_SHAPE}."
        )
    return candidates[0]


def ensure_web_ports_open(vnet_client: Any, subnet: Any) -> list[int]:
    """Ensure TCP 80 & 443 ingress rules exist on the subnet's primary Security List."""
    import oci

    sec_list_ids = list(getattr(subnet, "security_list_ids", None) or [])
    if not sec_list_ids:
        return []

    sec_list = vnet_client.get_security_list(sec_list_ids[0]).data
    existing_ingress = list(sec_list.ingress_security_rules or [])
    missing = missing_tcp_ingress_ports(existing_ingress, (80, 443))
    if not missing:
        return []

    updated_ingress = list(existing_ingress)
    for port in missing:
        updated_ingress.append(
            oci.core.models.IngressSecurityRule(
                protocol="6",
                source="0.0.0.0/0",
                source_type="CIDR_BLOCK",
                is_stateless=False,
                description=f"HindSight VN HTTPS/HTTP (TCP {port})",
                tcp_options=oci.core.models.TcpOptions(
                    destination_port_range=oci.core.models.PortRange(
                        min=port, max=port
                    )
                ),
            )
        )

    vnet_client.update_security_list(
        sec_list.id,
        oci.core.models.UpdateSecurityListDetails(
            ingress_security_rules=updated_ingress,
            egress_security_rules=sec_list.egress_security_rules,
        ),
    )
    return missing


def find_existing_instance(
    compute_client: Any,
    compartment_id: str,
    display_name: str,
) -> Any | None:
    """Return an existing active instance with the same display_name if one exists."""
    instances = compute_client.list_instances(
        compartment_id=compartment_id,
        display_name=display_name,
    ).data
    for inst in instances:
        if getattr(inst, "lifecycle_state", "") in ACTIVE_LIFECYCLE_STATES:
            return inst
    return None


def wait_for_running_and_public_ip(
    compute_client: Any,
    vnet_client: Any,
    compartment_id: str,
    instance_id: str,
    timeout_seconds: int = 420,
) -> tuple[Any, str]:
    """Poll until the instance is RUNNING and has a public IPv4 address."""
    deadline = time.monotonic() + timeout_seconds
    inst = compute_client.get_instance(instance_id).data
    while getattr(inst, "lifecycle_state", "") != "RUNNING":
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"Instance {instance_id} did not reach RUNNING within {timeout_seconds}s "
                f"(last state: {inst.lifecycle_state})."
            )
        if getattr(inst, "lifecycle_state", "") in {"TERMINATED", "TERMINATING"}:
            raise RuntimeError(
                f"Instance {instance_id} entered {inst.lifecycle_state} unexpectedly."
            )
        time.sleep(8)
        inst = compute_client.get_instance(instance_id).data

    public_ip = ""
    while not public_ip and time.monotonic() <= deadline:
        attachments = compute_client.list_vnic_attachments(
            compartment_id=compartment_id, instance_id=instance_id
        ).data
        for att in attachments:
            if getattr(att, "lifecycle_state", "") == "ATTACHED" and att.vnic_id:
                vnic = vnet_client.get_vnic(att.vnic_id).data
                if getattr(vnic, "public_ip", None):
                    public_ip = str(vnic.public_ip)
                    break
        if not public_ip:
            time.sleep(5)

    if not public_ip:
        raise TimeoutError(f"Instance {instance_id} is RUNNING but has no public IP yet.")
    return inst, public_ip


def setup_logging(log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    root = logging.getLogger("oracle_hunt_arm")
    root.setLevel(logging.INFO)
    root.handlers.clear()

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    root.addHandler(stream_handler)

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    root.addHandler(file_handler)


def run_hunt(
    config_path: Path,
    profile: str,
    ssh_key_path: Path,
    output_json: Path,
    spec: HuntSpec,
    dry_run: bool = False,
) -> dict[str, Any]:
    import oci

    validate_always_free_spec(spec)
    cfg = load_oci_config(config_path, profile=profile)
    compartment_id = cfg["tenancy"]
    region = cfg["region"]

    priv_key_path, ssh_pub_key = resolve_ssh_public_key(ssh_key_path)
    if priv_key_path is not None:
        logger.info("Using local SSH keypair: %s", priv_key_path)
    else:
        logger.info("Using SSH public key from SSH_PUBLIC_KEY environment variable.")

    identity_client = oci.identity.IdentityClient(cfg)
    compute_client = oci.core.ComputeClient(cfg)
    vnet_client = oci.core.VirtualNetworkClient(cfg)

    ads = identity_client.list_availability_domains(compartment_id).data
    if not ads:
        raise RuntimeError(f"No Availability Domains returned for region {region}.")
    ad_names = [ad.name for ad in ads]

    vcn, subnet = discover_public_subnet(vnet_client, compartment_id, spec.vcn_name)
    image = discover_ubuntu_arm_image(
        compute_client,
        compartment_id,
        operating_system=spec.operating_system,
        operating_system_version=spec.operating_system_version,
    )

    logger.info(
        "Region=%s | ADs=%s | VCN=%s | Subnet=%s | Image=%s",
        region,
        ", ".join(ad_names),
        vcn.display_name,
        subnet.display_name,
        image.display_name,
    )
    size_ladder = spec.effective_size_ladder()
    ladder_label = ", ".join(f"{c:g} OCPU / {m:g} GB" for c, m in size_ladder)
    logger.info(
        "Target Always Free shape: %s (ladder: [%s], %d GB boot volume)",
        ALWAYS_FREE_SHAPE,
        ladder_label,
        spec.boot_volume_size_in_gbs,
    )

    if spec.open_web_ports:
        added_ports = ensure_web_ports_open(vnet_client, subnet)
        if added_ports:
            logger.info("Opened TCP ingress ports %s on Security List.", added_ports)
        else:
            logger.info("TCP ingress ports 80 & 443 already open on Security List.")

    existing = find_existing_instance(compute_client, compartment_id, spec.display_name)
    if existing is not None:
        logger.info(
            "Found existing instance '%s' (%s, state=%s). Reusing it.",
            existing.display_name,
            existing.id,
            existing.lifecycle_state,
        )
        inst, public_ip = wait_for_running_and_public_ip(
            compute_client, vnet_client, compartment_id, existing.id
        )
        return _finalize_success(inst, public_ip, region, priv_key_path, output_json, spec)

    if dry_run:
        summary = {
            "status": "dry_run_ok",
            "region": region,
            "availability_domains": ad_names,
            "vcn_id": vcn.id,
            "vcn_name": vcn.display_name,
            "subnet_id": subnet.id,
            "subnet_name": subnet.display_name,
            "image_id": image.id,
            "image_name": image.display_name,
            "shape": ALWAYS_FREE_SHAPE,
            "size_ladder": [
                {"ocpus": c, "memory_in_gbs": m} for c, m in size_ladder
            ],
            "boot_volume_size_in_gbs": spec.boot_volume_size_in_gbs,
            "ssh_key_path": str(priv_key_path) if priv_key_path else "(env:SSH_PUBLIC_KEY)",
        }
        write_github_outputs({"provisioned": "false"})
        logger.info("Dry-run checks passed cleanly.")
        return summary

    attempt = 0
    while True:
        for ad_name in ad_names:
            attempt += 1
            req_ocpus, req_mem = size_ladder[(attempt - 1) % len(size_ladder)]
            launch_details = oci.core.models.LaunchInstanceDetails(
                availability_domain=ad_name,
                compartment_id=compartment_id,
                display_name=spec.display_name,
                shape=ALWAYS_FREE_SHAPE,
                shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                    ocpus=float(req_ocpus),
                    memory_in_gbs=float(req_mem),
                ),
                create_vnic_details=oci.core.models.CreateVnicDetails(
                    subnet_id=subnet.id,
                    assign_public_ip=True,
                ),
                source_details=oci.core.models.InstanceSourceViaImageDetails(
                    image_id=image.id,
                    boot_volume_size_in_gbs=int(spec.boot_volume_size_in_gbs),
                ),
                metadata={"ssh_authorized_keys": ssh_pub_key},
            )

            try:
                logger.info(
                    "[Attempt #%d] Requesting %s (%g OCPU / %g GB) in %s...",
                    attempt,
                    ALWAYS_FREE_SHAPE,
                    req_ocpus,
                    req_mem,
                    ad_name,
                )
                resp = compute_client.launch_instance(launch_details)
                created = resp.data
                logger.info(
                    "SUCCESS! Instance %s (%g OCPU / %g GB) accepted by Oracle (state=%s). Waiting for RUNNING + Public IP...",
                    created.id,
                    req_ocpus,
                    req_mem,
                    created.lifecycle_state,
                )
                inst, public_ip = wait_for_running_and_public_ip(
                    compute_client, vnet_client, compartment_id, created.id
                )
                won_spec = HuntSpec(
                    display_name=spec.display_name,
                    ocpus=req_ocpus,
                    memory_in_gbs=req_mem,
                    size_ladder=spec.size_ladder,
                    boot_volume_size_in_gbs=spec.boot_volume_size_in_gbs,
                    vcn_name=spec.vcn_name,
                    operating_system=spec.operating_system,
                    operating_system_version=spec.operating_system_version,
                    interval_seconds=spec.interval_seconds,
                    max_attempts=spec.max_attempts,
                    open_web_ports=spec.open_web_ports,
                    auto_deploy=spec.auto_deploy,
                    exit_zero_on_capacity=spec.exit_zero_on_capacity,
                )
                return _finalize_success(
                    inst, public_ip, region, priv_key_path, output_json, won_spec
                )
            except oci.exceptions.ServiceError as exc:
                category, rec_wait = classify_oci_error(
                    exc.status, exc.code, exc.message
                )
                if category.startswith("fatal_"):
                    logger.error(
                        "Stopping due to %s (status=%s, code=%s): %s",
                        category,
                        exc.status,
                        exc.code,
                        exc.message,
                    )
                    raise
                base_wait = max(spec.interval_seconds, rec_wait)
                jitter = random.uniform(3.0, 22.0)
                wait_s = round(base_wait + jitter, 1)
                logger.warning(
                    "[Attempt #%d] %s (status=%s, code=%s): %s -> retrying in %.1fs",
                    attempt,
                    category,
                    exc.status,
                    exc.code,
                    exc.message,
                    wait_s,
                )
            except Exception as exc:
                category, rec_wait = classify_oci_error(None, None, str(exc))
                wait_s = round(max(spec.interval_seconds, rec_wait) + random.uniform(3.0, 15.0), 1)
                logger.warning(
                    "[Attempt #%d] Transient error (%s): %s -> retrying in %.1fs",
                    attempt,
                    category,
                    exc,
                    wait_s,
                )

            if spec.max_attempts > 0 and attempt >= spec.max_attempts:
                if spec.exit_zero_on_capacity:
                    logger.info(
                        "Completed %d attempt(s); Singapore still out of capacity. Exiting 0 for next scheduled run.",
                        attempt,
                    )
                    write_github_outputs({"provisioned": "false"})
                    return {
                        "status": "out_of_capacity",
                        "region": region,
                        "attempts": attempt,
                    }
                raise RuntimeError(
                    f"Reached max_attempts={spec.max_attempts} without acquiring capacity."
                )
            time.sleep(wait_s)


def wait_for_ssh_port(
    host: str,
    port: int = 22,
    timeout_seconds: int = 180,
    poll_interval: float = 5.0,
) -> bool:
    """Poll TCP port 22 until Ubuntu sshd starts accepting connections."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=5.0):
                return True
        except OSError:
            time.sleep(poll_interval)
    return False


def _finalize_success(
    inst: Any,
    public_ip: str,
    region: str,
    priv_key_path: Path | None,
    output_json: Path,
    spec: HuntSpec,
) -> dict[str, Any]:
    api_host = public_ip.replace(".", "-") + ".sslip.io"
    key_display = str(priv_key_path) if priv_key_path else ".secrets/oracle_hindsight_ed25519"
    deploy_cmd = (
        f'.\\scripts\\deploy_to_oracle.ps1 -ServerIp "{public_ip}" '
        f'-SshKey "{key_display}"'
    )
    payload = {
        "status": "running",
        "provisioned_at_utc": datetime.now(timezone.utc).isoformat(),
        "region": region,
        "instance_id": inst.id,
        "display_name": inst.display_name,
        "shape": inst.shape,
        "ocpus": spec.ocpus,
        "memory_in_gbs": spec.memory_in_gbs,
        "public_ip": public_ip,
        "api_https_url": f"https://{api_host}",
        "ssh_user": "ubuntu",
        "ssh_key_path": key_display,
        "deploy_command": deploy_cmd,
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    write_github_outputs(
        {
            "provisioned": "true",
            "public_ip": public_ip,
            "api_https_url": f"https://{api_host}",
            "display_name": str(inst.display_name),
            "region": region,
            "ocpus": f"{spec.ocpus:g}",
            "memory_in_gbs": f"{spec.memory_in_gbs:g}",
        }
    )

    logger.info("============================================================")
    logger.info("PROVISIONED! Public IP: %s", public_ip)
    logger.info("HTTPS API host: https://%s", api_host)
    logger.info("Saved instance details to: %s", output_json)
    logger.info("Deploy command: %s", deploy_cmd)
    logger.info("============================================================")

    if spec.auto_deploy:
        if priv_key_path is None:
            raise RuntimeError(
                "--auto-deploy requires a local SSH private key file, not SSH_PUBLIC_KEY env."
            )
        logger.info("Waiting for SSH (TCP 22) on %s before auto-deploy...", public_ip)
        if not wait_for_ssh_port(public_ip, port=22, timeout_seconds=180):
            raise TimeoutError(
                f"SSH port 22 on {public_ip} did not become reachable within 180s."
            )
        logger.info("SSH port 22 reachable; waiting 12s for cloud-init authorized_keys...")
        time.sleep(12)
        ps_script = REPO_ROOT / "scripts" / "deploy_to_oracle.ps1"
        cmd = [
            "powershell",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(ps_script),
            "-ServerIp",
            public_ip,
            "-SshKey",
            str(priv_key_path),
        ]
        logger.info("Running auto-deploy: %s", " ".join(cmd))
        subprocess.run(cmd, check=True, cwd=str(REPO_ROOT))
    return payload


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Polite Always-Free Oracle ARM64 (VM.Standard.A1.Flex) slot hunter."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help=f"Path to OCI config file (default: {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument("--profile", default="DEFAULT", help="OCI config profile name.")
    parser.add_argument(
        "--ssh-key",
        type=Path,
        default=DEFAULT_SSH_KEY_PATH,
        help=f"Path to SSH private key (auto-generated if absent; default: {DEFAULT_SSH_KEY_PATH})",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=DEFAULT_OUTPUT_JSON,
        help=f"Where to save provisioned instance JSON (default: {DEFAULT_OUTPUT_JSON})",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=DEFAULT_LOG_PATH,
        help=f"Log file path (default: {DEFAULT_LOG_PATH})",
    )
    parser.add_argument("--display-name", default="hindsight-vn-backend")
    parser.add_argument(
        "--ocpus",
        type=float,
        default=2.0,
        help="Always Free OCPUs (1-4; default: 2 for better Singapore slot availability).",
    )
    parser.add_argument(
        "--memory-gb",
        type=float,
        default=12.0,
        help="Always Free RAM in GB (1-24, max 6 GB/OCPU; default: 12).",
    )
    parser.add_argument(
        "--size-ladder",
        default="",
        help="Optional comma-separated '<ocpus>:<ram_gb>' ladder to alternate across attempts (e.g. '4:24,2:12').",
    )
    parser.add_argument(
        "--boot-volume-gb",
        type=int,
        default=60,
        help="Boot volume size in GB (50-200; default: 60).",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=75,
        help="Base seconds between retries (min 30; default: 75).",
    )
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=0,
        help="Maximum attempts (0 = keep retrying until provisioned).",
    )
    parser.add_argument(
        "--no-open-web-ports",
        action="store_true",
        help="Skip auto-adding TCP 80/443 ingress rules to the subnet Security List.",
    )
    parser.add_argument(
        "--auto-deploy",
        action="store_true",
        help="Automatically run scripts/deploy_to_oracle.ps1 right after VM is RUNNING.",
    )
    parser.add_argument(
        "--exit-zero-on-capacity",
        action="store_true",
        help="Exit with code 0 when --max-attempts ends due to Out of host capacity (ideal for GitHub Actions).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate OCI auth, VCN/subnet, Ubuntu ARM64 image, and firewall rules without launching.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    setup_logging(args.log_file)
    spec = HuntSpec(
        display_name=args.display_name,
        ocpus=args.ocpus,
        memory_in_gbs=args.memory_gb,
        size_ladder=parse_size_ladder(args.size_ladder),
        boot_volume_size_in_gbs=args.boot_volume_gb,
        interval_seconds=args.interval,
        max_attempts=args.max_attempts,
        open_web_ports=not args.no_open_web_ports,
        auto_deploy=args.auto_deploy,
        exit_zero_on_capacity=args.exit_zero_on_capacity,
    )
    try:
        result = run_hunt(
            config_path=args.config,
            profile=args.profile,
            ssh_key_path=args.ssh_key,
            output_json=args.output_json,
            spec=spec,
            dry_run=args.dry_run,
        )
        print(json.dumps(result, indent=2))
        return 0
    except KeyboardInterrupt:
        logger.info("Stopped by user (Ctrl+C).")
        return 130
    except Exception as exc:
        logger.error("Failed: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
