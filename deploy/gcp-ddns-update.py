#!/usr/bin/env python3
"""
Lightweight Google Cloud DNS Dynamic DNS (A + AAAA) Updater for Raspberry Pi.

Uses only Python stdlib + `cryptography` (already installed in /opt/sms-app/venv)
to authenticate with a Google Cloud Service Account JSON key and update both:
  - A record    -> Router's current public IPv4
  - AAAA record -> Raspberry Pi's own global IPv6 address (native IPv6, no NAT66)

Configuration (in /etc/sms-app/env or environment):
  GCP_SA_KEY_FILE=/etc/sms-app/gcp-dns-sa.json
  GCP_DNS_ZONE=example-zone
  GCP_DNS_DOMAIN=sms.example.com
  GCP_DNS_TTL=300
"""
from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
logger = logging.getLogger("gcp-ddns")

IPV4_CHECK_URLS = (
    "https://api4.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://v4.ident.me",
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def load_env_file(path: str = "/etc/sms-app/env") -> None:
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def get_public_ipv4() -> str | None:
    for url in IPV4_CHECK_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "rasp-sms-ddns/1.0"})
            with urllib.request.urlopen(req, timeout=8) as resp:  # nosec B310
                candidate = resp.read().decode("utf-8").strip()
                ip = ipaddress.IPv4Address(candidate)
                if ip.is_global:
                    return str(ip)
        except Exception:
            continue
    return None


IPV6_PROBE_TARGETS = (
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
)


def _probe_ipv6_connectivity(source_ip: str) -> bool:
    """Return True if source_ip can reach an external IPv6 probe target."""
    for target in IPV6_PROBE_TARGETS:
        try:
            res = subprocess.run(  # nosec B603
                ["/usr/bin/ping", "-6", "-c", "1", "-W", "2", "-I", source_ip, target],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=4,
                check=False,
            )
            if res.returncode == 0:
                return True
        except Exception:
            continue
    return False


def _remove_stale_ipv6(ifname: str, address: str, prefixlen: int) -> None:
    """Remove a deprecated or unreachable stale SLAAC IPv6 address and its on-link prefix route."""
    try:
        subprocess.run(  # nosec B603
            ["/usr/sbin/ip", "-6", "addr", "del", f"{address}/{prefixlen}", "dev", ifname],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        net = ipaddress.IPv6Interface(f"{address}/{prefixlen}").network
        subprocess.run(  # nosec B603
            ["/usr/sbin/ip", "-6", "route", "del", str(net), "dev", ifname],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        logger.info("Removed stale IPv6 address %s/%d on %s", address, prefixlen, ifname)
    except Exception as exc:
        logger.warning("Failed to remove stale IPv6 %s/%d on %s: %s", address, prefixlen, ifname, exc)


def get_local_global_ipv6() -> str | None:
    """Read the Raspberry Pi's active global unicast IPv6 address (2000::/3) and prune stale prefixes."""
    try:
        out = subprocess.check_output(  # nosec B603
            ["/usr/sbin/ip", "-6", "-j", "addr", "show", "scope", "global"],
            text=True,
            timeout=5,
        )
        ifaces = json.loads(out)
        candidates: list[tuple[bool, int, str, str, int]] = []
        for iface in ifaces:
            ifname = str(iface.get("ifname", ""))
            if not ifname or ifname == "lo":
                continue
            for addr_info in iface.get("addr_info", []):
                if addr_info.get("family") != "inet6":
                    continue
                local = addr_info.get("local", "")
                prefixlen = int(addr_info.get("prefixlen", 64))
                try:
                    ip = ipaddress.IPv6Address(local)
                except ValueError:
                    continue
                if not ip.is_global:
                    continue
                pref_lft = int(addr_info.get("preferred_life_time", 0))
                if addr_info.get("deprecated") or pref_lft == 0:
                    _remove_stale_ipv6(ifname, str(ip), prefixlen)
                    continue
                is_temp = bool(addr_info.get("temporary"))
                candidates.append((not is_temp, pref_lft, str(ip), ifname, prefixlen))

        if not candidates:
            return None

        # Sort permanent/EUI-64 first, then highest remaining preferred_life_time (freshest RA)
        candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)

        if len(candidates) == 1:
            return candidates[0][2]

        # Multiple global IPv6 prefixes present: probe each to identify live vs stale ISP prefixes
        reachable: list[tuple[bool, int, str, str, int]] = []
        unreachable: list[tuple[bool, int, str, str, int]] = []
        for item in candidates:
            if _probe_ipv6_connectivity(item[2]):
                reachable.append(item)
            else:
                unreachable.append(item)

        if reachable:
            for stale in unreachable:
                _remove_stale_ipv6(stale[3], stale[2], stale[4])
            return reachable[0][2]

        return candidates[0][2]
    except Exception as exc:
        logger.warning("Could not inspect local IPv6 interfaces: %s", exc)
    return None



def get_gcp_access_token(sa_info: dict[str, Any]) -> str:
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claim = {
        "iss": sa_info["client_email"],
        "scope": "https://www.googleapis.com/auth/ndev.clouddns.readwrite",
        "aud": sa_info.get("token_uri", "https://oauth2.googleapis.com/token"),
        "iat": now,
        "exp": now + 3600,
    }
    signing_input = f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(claim).encode())}".encode("ascii")
    private_key = serialization.load_pem_private_key(
        sa_info["private_key"].encode("utf-8"),
        password=None,
    )
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())  # type: ignore[union-attr]
    assertion = f"{signing_input.decode('ascii')}.{_b64url(signature)}"

    body = urllib.parse.urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        claim["aud"],
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
        data = json.loads(resp.read().decode("utf-8"))
        return str(data["access_token"])


def gcp_dns_request(
    method: str,
    url: str,
    token: str,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method=method,
    )
    with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def discover_zone_name(project: str, fqdn: str, token: str) -> str | None:
    """Auto-discover the Cloud DNS managed zone name whose dnsName matches fqdn."""
    url = f"https://dns.googleapis.com/dns/v1/projects/{project}/managedZones"
    zones = gcp_dns_request("GET", url, token).get("managedZones", [])
    best_zone: str | None = None
    best_len = -1
    for z in zones:
        dns_name = str(z.get("dnsName", ""))
        z_name = str(z.get("name", ""))
        if fqdn == dns_name or fqdn.endswith(f".{dns_name}"):
            if len(dns_name) > best_len:
                best_len = len(dns_name)
                best_zone = z_name
    return best_zone


def upsert_record(
    project: str,
    zone: str,
    fqdn: str,
    rtype: str,
    target_ip: str,
    ttl: int,
    token: str,
) -> bool:
    base_url = f"https://dns.googleapis.com/dns/v1/projects/{project}/managedZones/{zone}"
    query = urllib.parse.urlencode({"name": fqdn, "type": rtype})
    existing = gcp_dns_request("GET", f"{base_url}/rrsets?{query}", token).get("rrsets", [])

    if existing and existing[0].get("rrdatas") == [target_ip]:
        logger.info("%s %s is already up to date (%s)", fqdn, rtype, target_ip)
        return False

    change: dict[str, Any] = {
        "additions": [
            {
                "name": fqdn,
                "type": rtype,
                "ttl": ttl,
                "rrdatas": [target_ip],
            }
        ]
    }
    if existing:
        change["deletions"] = existing

    gcp_dns_request("POST", f"{base_url}/changes", token, change)
    logger.info("Updated %s %s -> %s (TTL %ds)", fqdn, rtype, target_ip, ttl)
    return True


def main() -> int:
    load_env_file()
    key_file = os.environ.get("GCP_SA_KEY_FILE", "/etc/sms-app/gcp-dns-sa.json")
    zone = os.environ.get("GCP_DNS_ZONE", "").strip()
    domain = os.environ.get("GCP_DNS_DOMAIN", "sms.example.com").strip()
    ttl = int(os.environ.get("GCP_DNS_TTL", "300"))

    if not domain.endswith("."):
        domain = f"{domain}."

    if not os.path.exists(key_file):
        logger.error("Service Account key file not found at %s", key_file)
        return 1

    with open(key_file, encoding="utf-8") as f:
        sa_info = json.load(f)

    project = os.environ.get("GCP_PROJECT_ID") or sa_info.get("project_id")
    if not project:
        logger.error("project_id missing from %s", key_file)
        return 1

    ipv4 = get_public_ipv4()
    ipv6 = get_local_global_ipv6()
    if not ipv4 and not ipv6:
        logger.error("Could not determine either public IPv4 or global IPv6 address")
        return 1

    token = get_gcp_access_token(sa_info)
    if not zone:
        discovered = discover_zone_name(project, domain, token)
        if not discovered:
            logger.error("Could not auto-discover Cloud DNS zone for %s in project %s", domain, project)
            return 1
        zone = discovered
        logger.info("Auto-discovered Google Cloud DNS zone: %s", zone)

    if ipv4:
        upsert_record(project, zone, domain, "A", ipv4, ttl, token)
    if ipv6:
        upsert_record(project, zone, domain, "AAAA", ipv6, ttl, token)

    return 0


if __name__ == "__main__":
    sys.exit(main())
