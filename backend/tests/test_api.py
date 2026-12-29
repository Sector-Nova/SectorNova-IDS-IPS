from datetime import datetime, timedelta, timezone
import json
import tempfile
import sqlite3
import socket
import time
from types import SimpleNamespace
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.app.api.alerts import load_alerts
from backend.app.core.config import settings
from backend.app.core.network import normalize_ip
from backend.app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
    validate_password_strength,
)
from backend.app.db.database import (
    add_user,
    connection,
    create_admin_if_missing,
    initialize_database,
    record_request_log,
    record_visitor_event,
    set_blocked_ip,
)
from backend.app.main import app
from backend.app.services.access_analyzer import analyze_visitor_event
from backend.app.services.connection_monitor import _event_for_connection
from backend.app.services.network_inventory import (
    classify_address,
    should_ignore_visitor_ip,
    startup_interface_urls,
)
from backend.app.services import tunnel_manager
from backend.app.services.tunnel_manager import (
    parse_cloudflare_url,
    parse_ngrok_url,
)
from backend.app.utils.client_ip import resolve_client_identity
from backend.app.utils.totp import verify_totp
from backend.app.services.packet_monitor import process_packet
from backend.app.api.ws import should_stream_access_event


class ClientAddressOverride:
    def __init__(self, application, client_ip, dest_ip="192.168.1.1"):
        self.application = application
        self.client_ip = client_ip
        self.dest_ip = dest_ip

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            scope = dict(scope)
            scope["client"] = (self.client_ip, 54321)
            scope["server"] = (self.dest_ip, 8000)
        await self.application(scope, receive, send)


class StarterTests(unittest.TestCase):
    def test_demo_alerts_have_expected_shape(self):
        alerts = load_alerts()
        self.assertTrue(alerts)
        self.assertEqual(alerts[0]["id"], 1)
        self.assertIn(alerts[0]["severity"], {"low", "high"})

    def test_password_hash_and_separate_token_audiences(self):
        hashed = hash_password("a-long-test-password")
        self.assertTrue(hashed.startswith("$2"))
        self.assertTrue(verify_password("a-long-test-password", hashed))
        self.assertFalse(verify_password("a-different-password", hashed))
        admin_token = create_access_token("test-admin", audience="admin")
        site_token = create_access_token("test-learner", audience="site")
        self.assertEqual(decode_access_token(admin_token), "test-admin")
        self.assertIsNone(decode_access_token(site_token))
        self.assertEqual(decode_access_token(site_token, audience="site"), "test-learner")

    def test_forwarded_ip_is_used_only_for_trusted_proxy_peers(self):
        identity = resolve_client_identity(
            "127.0.0.1",
            {"CF-Connecting-IP": "203.0.113.9", "Host": "sample.trycloudflare.com"},
            {"127.0.0.1/32", "::1/128"},
            "cloudflare",
        )
        self.assertEqual(identity.client_ip, "203.0.113.9")
        self.assertEqual(identity.via_tunnel, "cloudflare")
        self.assertEqual(identity.tunnel_hostname, "sample.trycloudflare.com")

        spoofed = resolve_client_identity(
            "192.168.1.50",
            {"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-For": "203.0.113.10"},
            {"127.0.0.1/32", "::1/128"},
            "cloudflare",
        )
        self.assertEqual(spoofed.client_ip, "192.168.1.50")
        self.assertFalse(spoofed.trusted_header)
        ngrok = resolve_client_identity(
            "127.0.0.1",
            {"X-Forwarded-For": "203.0.113.11, 198.51.100.8"},
            {"127.0.0.1/32"},
            "ngrok",
        )
        self.assertEqual(ngrok.client_ip, "203.0.113.11")
        self.assertEqual(ngrok.via_tunnel, "ngrok")
        ngrok_chain = resolve_client_identity(
            "127.0.0.1",
            {"X-Forwarded-For": "127.0.0.1, 203.0.113.13"},
            {"127.0.0.1/32"},
            "ngrok",
        )
        self.assertEqual(ngrok_chain.client_ip, "203.0.113.13")
        direct = resolve_client_identity(
            "192.168.1.50",
            {"X-Forwarded-For": "203.0.113.12"},
            {"192.168.1.0/24"},
            "direct",
        )
        self.assertEqual(direct.client_ip, "192.168.1.50")
        tailscale = resolve_client_identity(
            "100.64.1.2", {}, set(), "tailscale"
        )
        self.assertEqual(tailscale.client_ip, "100.64.1.2")
        self.assertEqual(tailscale.via_tunnel, "tailscale")

    def test_tunnel_url_parsing_and_totp(self):
        self.assertEqual(
            parse_cloudflare_url(
                "INF Registered tunnel connection\nhttps://sector-quiet.trycloudflare.com"
            ),
            "https://sector-quiet.trycloudflare.com",
        )
        self.assertIsNone(parse_cloudflare_url("cloudflared started without a URL"))
        self.assertEqual(
            parse_ngrok_url({
                "tunnels": [
                    {"public_url": "http://localhost:8000"},
                    {"public_url": "https://sector.ngrok-free.app"},
                ],
            }),
            "https://sector.ngrok-free.app",
        )
        self.assertIsNone(parse_ngrok_url({"tunnels": []}))
        self.assertTrue(verify_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "287082", 59))
        self.assertFalse(verify_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "000000", 59))
        self.assertEqual(
            validate_password_strength("A-secure-test-password-2026!"),
            "A-secure-test-password-2026!",
        )

    def test_access_monitor_poll_requests_do_not_loop_back_over_websocket(self):
        self.assertFalse(should_stream_access_event({
            "layer": "HTTP",
            "path": "/api/admin/access/visitors",
        }))
        self.assertFalse(should_stream_access_event({
            "layer": "HTTP",
            "path": "/api/admin/access/visitors/192.0.2.1",
        }))
        self.assertTrue(should_stream_access_event({
            "layer": "HTTP",
            "path": "/api/site/courses",
        }))
        self.assertTrue(should_stream_access_event({
            "layer": "PACKET",
            "path": "",
        }))

    def test_ip_normalization_and_network_classification(self):
        self.assertEqual(normalize_ip("::ffff:192.168.1.5"), "192.168.1.5")
        self.assertEqual(classify_address("127.0.0.1")[0], "loopback")
        self.assertEqual(classify_address("169.254.1.4")[0], "link-local")
        self.assertEqual(classify_address("::1")[0], "loopback")
        same_subnet = [{
            "name": "eth0",
            "network_type": "ethernet",
            "ipv4": ["192.168.1.1"],
            "ipv6": [],
            "addresses": [{
                "family": "IPv4", "ip": "192.168.1.1",
                "netmask": "255.255.255.0", "broadcast": "192.168.1.255",
            }],
        }]
        with patch(
            "backend.app.services.network_inventory.get_interfaces",
            return_value=same_subnet,
        ):
            self.assertEqual(classify_address("192.168.1.45")[0], "lan")
            self.assertEqual(classify_address("10.8.0.5")[0], "other-subnet")
        fake_host_only = [{
            "name": "vboxnet0",
            "network_type": "vm-host-only",
            "ipv4": ["192.168.56.1"],
            "ipv6": [],
            "addresses": [{
                "family": "IPv4", "ip": "192.168.56.1",
                "netmask": "255.255.255.0",
            }],
        }]
        with patch(
            "backend.app.services.network_inventory.get_interfaces",
            return_value=fake_host_only,
        ):
            self.assertEqual(
                classify_address("192.168.56.20", "vboxnet0")[0],
                "vm-host-only",
            )
        with patch(
            "backend.app.services.network_inventory.get_interfaces",
            return_value=[{
                "name": "VMware Network Adapter",
                "is_up": True,
                "network_type": "vm-host-only",
                "ipv4": [],
                "ipv6": ["fe80::1"],
            }],
        ):
            urls = startup_interface_urls(8000)
        self.assertIn("%25VMware%20Network%20Adapter", urls[0][2])

    def test_tcp_connection_without_http_records_layer_two_event(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"):
                initialize_database()
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                    listener.bind(("127.0.0.1", 0))
                    listener.listen(1)
                    port = listener.getsockname()[1]
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        remote = SimpleNamespace(ip="10.8.0.5", port=51432)
                        local = SimpleNamespace(ip="192.168.56.1", port=port)
                        row = SimpleNamespace(
                            laddr=local, raddr=remote, status="ESTABLISHED"
                        )
                        with patch(
                            "backend.app.services.connection_monitor.describe_connection",
                            return_value={
                                "interface_name": "vboxnet0",
                                "network_type": "other-subnet",
                                "ip_version": 4,
                            },
                        ), patch(
                            "backend.app.services.network_inventory.get_interfaces",
                            return_value=[{
                                "name": "vboxnet0",
                                "network_type": "vm-host-only",
                                "ipv4": ["192.168.56.1"],
                                "ipv6": [],
                                "addresses": [{
                                    "family": "IPv4", "ip": "192.168.56.1",
                                    "netmask": "255.255.255.0",
                                }],
                            }],
                        ):
                            event = _event_for_connection(row, port, 1700000000.0)
                            self.assertEqual(event["client_ip"], "10.8.0.5")
                            self.assertEqual(event["layer"], "TCP")
                            self.assertTrue(analyze_visitor_event(event))
                with connection() as conn:
                    stored = conn.execute(
                        "SELECT layer, client_ip FROM visitor_events WHERE layer = 'TCP'"
                    ).fetchone()
                self.assertEqual((stored["layer"], stored["client_ip"]), ("TCP", "10.8.0.5"))

    def test_http_visitors_from_same_and_different_networks_are_listed(self):
        interfaces = [{
            "name": "eth0",
            "network_type": "ethernet",
            "ipv4": ["192.168.1.1"],
            "ipv6": [],
            "is_up": True,
            "addresses": [{
                "family": "IPv4", "ip": "192.168.1.1",
                "netmask": "255.255.255.0", "broadcast": "192.168.1.255",
            }],
        }]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "direct"), \
                    patch.object(settings, "trusted_proxies", set()), \
                    patch("backend.app.main.get_interfaces", return_value=interfaces), \
                    patch("backend.app.services.network_inventory.get_interfaces", return_value=interfaces), \
                    patch("backend.app.main.start_inventory_monitor"), \
                    patch("backend.app.main.start_connection_monitor"), \
                    patch("backend.app.main.start_packet_monitor"), \
                    patch("backend.app.main.start_firewall_drop_monitor"):
                initialize_database()
                create_admin_if_missing(
                    "network-admin",
                    hash_password("a-secure-network-admin-password"),
                )
                with connection() as conn:
                    conn.execute(
                        "UPDATE users SET must_change_password = 0 WHERE username = ?",
                        ("network-admin",),
                    )
                token = create_access_token("network-admin", audience="admin")
                for peer_ip, expected_type, expected_nat in (
                    ("192.168.1.50", "lan", 0),
                    ("10.8.0.5", "other-subnet", 0),
                    ("172.16.5.9", "other-subnet", 0),
                    ("203.0.113.10", "other-subnet", 0),
                    ("10.0.2.2", "vm-nat", 1),
                ):
                    with TestClient(
                        ClientAddressOverride(app, peer_ip),
                        raise_server_exceptions=False,
                    ) as client:
                        response = client.get(
                            "/api/site/courses",
                            headers={"X-Forwarded-For": "198.51.100.40"},
                        )
                        self.assertEqual(response.status_code, 200)
                        with connection() as conn:
                            visitor = conn.execute(
                                "SELECT peer_ip, client_ip, dest_ip, interface_name, "
                                "network_type, ip_version, behind_nat "
                                "FROM visitor_events WHERE client_ip = ? AND layer = 'HTTP' "
                                "ORDER BY id DESC LIMIT 1",
                                (peer_ip,),
                            ).fetchone()
                        self.assertIsNotNone(visitor)
                        self.assertEqual(visitor["peer_ip"], peer_ip)
                        self.assertEqual(visitor["client_ip"], peer_ip)
                        self.assertEqual(visitor["dest_ip"], "192.168.1.1")
                        self.assertEqual(visitor["interface_name"], "eth0")
                        self.assertEqual(visitor["network_type"], expected_type)
                        self.assertEqual(visitor["ip_version"], 4)
                        self.assertEqual(visitor["behind_nat"], expected_nat)
                        with patch.object(settings, "debug_whoami", True):
                            identity = client.get("/api/whoami-debug")
                        self.assertEqual(identity.status_code, 200)
                        self.assertEqual(identity.json()["peer_ip"], peer_ip)
                        self.assertEqual(identity.json()["client_ip"], peer_ip)
                    with TestClient(
                        ClientAddressOverride(app, "127.0.0.1"),
                        raise_server_exceptions=False,
                    ) as admin_client:
                        response = admin_client.get(
                            "/api/admin/access/visitors",
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        self.assertEqual(response.status_code, 200)
                        listed = {row["client_ip"]: row for row in response.json()}
                        self.assertIn(peer_ip, listed)
                        self.assertEqual(listed[peer_ip]["network_type"], expected_type)
                        self.assertEqual(bool(listed[peer_ip]["behind_nat"]), bool(expected_nat))
                        self.assertEqual(listed[peer_ip]["ip_version"], 4)
                        identity = admin_client.get(
                            "/api/admin/access/debug/whoami",
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        self.assertEqual(identity.status_code, 200)
                        self.assertEqual(identity.json()["peer_ip"], "127.0.0.1")
                        diagnostics = admin_client.get(
                            "/api/admin/access/diagnostics",
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        self.assertEqual(diagnostics.status_code, 200)
                        self.assertTrue(any(
                            item["name"] == "eth0" and item["remote_testable"]
                            for item in diagnostics.json()["interfaces"]
                        ))
                        if peer_ip == "10.8.0.5":
                            self.assertTrue(analyze_visitor_event({
                                "timestamp": 1700000100.0,
                                "peer_ip": peer_ip,
                                "client_ip": peer_ip,
                                "dest_ip": "192.168.1.1",
                                "dest_port": 8000,
                                "interface_name": "eth0",
                                "network_type": expected_type,
                                "ip_version": 4,
                                "layer": "TCP",
                                "details": "remote_port=51432;state=ESTABLISHED",
                            }))
                            activity = admin_client.get(
                                "/api/admin/access/network-activity?limit=100",
                                headers={"Authorization": f"Bearer {token}"},
                            )
                            self.assertEqual(activity.status_code, 200)
                            self.assertTrue(any(
                                row["client_ip"] == peer_ip and row["layer"] == "TCP"
                                for row in activity.json()
                            ))

    def test_device_cookie_groups_ipv4_and_ipv6_and_filters_background_requests(self):
        interfaces = [{
            "name": "eth0",
            "network_type": "ethernet",
            "ipv4": ["192.168.1.1"],
            "ipv6": [],
            "is_up": True,
            "addresses": [{
                "family": "IPv4", "ip": "192.168.1.1",
                "netmask": "255.255.255.0", "broadcast": "192.168.1.255",
            }],
        }]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "direct"), \
                    patch.object(settings, "trusted_proxies", set()), \
                    patch("backend.app.main.get_interfaces", return_value=interfaces), \
                    patch("backend.app.services.network_inventory.get_interfaces", return_value=interfaces), \
                    patch("backend.app.main.start_inventory_monitor"), \
                    patch("backend.app.main.start_connection_monitor"), \
                    patch("backend.app.main.start_packet_monitor"), \
                    patch("backend.app.main.start_firewall_drop_monitor"):
                initialize_database()
                create_admin_if_missing(
                    "device-admin",
                    hash_password("a-secure-device-admin-password"),
                )
                with connection() as conn:
                    conn.execute(
                        "UPDATE users SET must_change_password = 0 WHERE username = ?",
                        ("device-admin",),
                    )
                token = create_access_token("device-admin", audience="admin")
                auth = {"Authorization": f"Bearer {token}"}

                with TestClient(
                    ClientAddressOverride(app, "203.0.113.25"),
                    raise_server_exceptions=False,
                ) as ipv4_client:
                    first = ipv4_client.get("/api/site/courses")
                    self.assertEqual(first.status_code, 200)
                    cookie = first.headers.get("set-cookie", "")
                    self.assertIn("sectornova_device_id=", cookie)
                    self.assertIn("Path=/", cookie)
                    self.assertIn("HttpOnly", cookie)
                    self.assertIn("SameSite=Lax", cookie)
                    device_id = cookie.split(";", 1)[0].split("=", 1)[1]
                    self.assertGreaterEqual(len(device_id), 8)
                    followed = ipv4_client.get("/api/site/courses")
                    self.assertEqual(followed.status_code, 200)
                    self.assertNotIn("set-cookie", followed.headers)
                    self.assertEqual(ipv4_client.get("/favicon.svg").status_code, 200)
                    self.assertEqual(
                        ipv4_client.get("/api/public-access/status").status_code,
                        200,
                    )
                    self.assertEqual(
                        ipv4_client.get("/api/site/courses").status_code,
                        200,
                    )

                with TestClient(
                    ClientAddressOverride(app, "2001:db8::44"),
                    raise_server_exceptions=False,
                ) as ipv6_client:
                    for _ in range(2):
                        response = ipv6_client.get(
                            "/api/site/courses",
                            headers={"Cookie": f"sectornova_device_id={device_id}"},
                        )
                        self.assertEqual(response.status_code, 200)

                with TestClient(
                    ClientAddressOverride(app, "203.0.113.25"),
                    raise_server_exceptions=False,
                ) as other_device:
                    response = other_device.get(
                        "/api/site/courses",
                        headers={"Cookie": "sectornova_device_id=OTHER_DEVICE_1234"},
                    )
                    self.assertEqual(response.status_code, 200)

                with TestClient(
                    ClientAddressOverride(app, "2001:db8::99"),
                    raise_server_exceptions=False,
                ) as ipv6_only:
                    response = ipv6_only.get("/api/site/courses")
                    self.assertEqual(response.status_code, 200)

                with TestClient(
                    ClientAddressOverride(app, "127.0.0.1"),
                    raise_server_exceptions=False,
                ) as admin_client:
                    listing = admin_client.get(
                        "/api/admin/access/visitors",
                        headers=auth,
                    )
                    self.assertEqual(listing.status_code, 200)
                    rows = listing.json()
                    device_rows = [
                        row for row in rows if row["device_id"] == device_id
                    ]
                    self.assertEqual(len(device_rows), 1)
                    device_row = device_rows[0]
                    self.assertEqual(device_row["client_ip"], "203.0.113.25")
                    self.assertEqual(device_row["ipv4_addresses"], ["203.0.113.25"])
                    self.assertEqual(
                        device_row["ipv6_addresses"],
                        ["2001:db8::44"],
                    )
                    self.assertEqual(device_row["total_requests"], 5)
                    self.assertEqual(
                        {activity["path"] for activity in device_row["activities"]},
                        {"/api/site/courses"},
                    )
                    other_row = next(
                        row for row in rows
                        if row["device_id"] == "OTHER_DEVICE_1234"
                    )
                    self.assertEqual(other_row["client_ip"], "203.0.113.25")
                    self.assertEqual(other_row["total_requests"], 1)
                    self.assertNotEqual(other_row["visitor_key"], device_row["visitor_key"])
                    ipv6_only_row = next(
                        row for row in rows
                        if "2001:db8::99" in row["ip_addresses"]
                    )
                    self.assertEqual(ipv6_only_row["client_ip"], "2001:db8::99")
                    self.assertEqual(ipv6_only_row["ipv4_addresses"], [])
                    self.assertEqual(ipv6_only_row["ipv6_addresses"], ["2001:db8::99"])

                    detail = admin_client.get(
                        f"/api/admin/access/visitors/{device_id}",
                        headers=auth,
                    )
                    self.assertEqual(detail.status_code, 200)
                    payload = detail.json()
                    self.assertEqual(payload["client_ip"], "203.0.113.25")
                    self.assertEqual(payload["ipv6_addresses"], ["2001:db8::44"])
                    self.assertEqual(len(payload["timeline"]), 5)
                    self.assertEqual(
                        {event["client_ip"] for event in payload["timeline"]},
                        {"203.0.113.25", "2001:db8::44"},
                    )
                    self.assertEqual(
                        admin_client.get(
                            "/api/admin/access/visitors/203.0.113.25",
                            headers=auth,
                        ).status_code,
                        200,
                    )
                    self.assertEqual(
                        admin_client.get(
                            "/api/admin/access/visitors/2001:db8::44",
                            headers=auth,
                        ).status_code,
                        200,
                    )

                with connection() as conn:
                    filtered_count = conn.execute(
                        "SELECT COUNT(*) FROM visitor_events "
                        "WHERE layer = 'HTTP' AND path IN "
                        "('/api/public-access/status', '/favicon.svg')"
                    ).fetchone()[0]
                self.assertGreaterEqual(filtered_count, 2)

    def test_cloudflare_tunnel_records_real_ip_and_hides_public_admin(self):
        interfaces = [{
            "name": "eth0",
            "network_type": "ethernet",
            "ipv4": ["192.168.1.1"],
            "ipv6": [],
            "is_up": True,
            "addresses": [{
                "family": "IPv4", "ip": "192.168.1.1",
                "netmask": "255.255.255.0", "broadcast": "192.168.1.255",
            }],
        }]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "cloudflare"), \
                    patch.object(settings, "trusted_proxies", {"127.0.0.1/32", "::1/128"}), \
                    patch.object(settings, "debug_whoami", True), \
                    patch.object(tunnel_manager, "_observed_hostname", ""), \
                    patch("backend.app.main.get_interfaces", return_value=interfaces), \
                    patch("backend.app.services.network_inventory.get_interfaces", return_value=interfaces), \
                    patch("backend.app.main.start_inventory_monitor"), \
                    patch("backend.app.main.start_connection_monitor"), \
                    patch("backend.app.main.start_packet_monitor"), \
                    patch("backend.app.main.start_firewall_drop_monitor"):
                initialize_database()
                create_admin_if_missing("tunnel-admin", hash_password("a-secure-test-password"))
                with connection() as conn:
                    conn.execute(
                        "UPDATE users SET must_change_password = 0 WHERE username = ?",
                        ("tunnel-admin",),
                    )
                token = create_access_token("tunnel-admin", audience="admin")
                with TestClient(
                    ClientAddressOverride(app, "127.0.0.1"),
                    raise_server_exceptions=False,
                    base_url="http://sector.trycloudflare.com",
                ) as public_client:
                    response = public_client.get(
                        "/api/site/courses",
                        headers={"CF-Connecting-IP": "203.0.113.9"},
                    )
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(public_client.get("/api/health").status_code, 200)
                    identity = public_client.get(
                        "/api/whoami-debug",
                        headers={"CF-Connecting-IP": "203.0.113.9"},
                    ).json()
                    self.assertEqual(identity["peer_ip"], "127.0.0.1")
                    self.assertEqual(identity["client_ip"], "203.0.113.9")
                    self.assertEqual(identity["via_tunnel"], "cloudflare")
                    self.assertEqual(
                        public_client.get(
                            "/admin",
                            headers={"CF-Connecting-IP": "203.0.113.9"},
                        ).status_code,
                        404,
                    )
                    self.assertEqual(
                        public_client.get(
                            "/api/admin/access/visitors",
                            headers={
                                "CF-Connecting-IP": "203.0.113.9",
                                "Authorization": f"Bearer {token}",
                            },
                        ).status_code,
                        404,
                    )
                    with connection() as conn:
                        visitor = conn.execute(
                            "SELECT peer_ip, client_ip, network_type, via_tunnel, "
                            "tunnel_hostname, country, source FROM visitor_events "
                            "WHERE client_ip = '203.0.113.9' ORDER BY id DESC LIMIT 1"
                        ).fetchone()
                    self.assertIsNotNone(visitor)
                    self.assertEqual(visitor["peer_ip"], "127.0.0.1")
                    self.assertEqual(visitor["client_ip"], "203.0.113.9")
                    self.assertEqual(visitor["network_type"], "tunnel-public")
                    self.assertEqual(visitor["via_tunnel"], "cloudflare")
                    self.assertEqual(visitor["tunnel_hostname"], "sector.trycloudflare.com")
                    self.assertEqual(visitor["source"], "visitor")
                    with connection() as conn:
                        internal_check = conn.execute(
                            "SELECT client_ip, source FROM visitor_events "
                            "WHERE client_ip = '127.0.0.1' ORDER BY id DESC LIMIT 1"
                        ).fetchone()
                    self.assertEqual(internal_check["source"], "tunnel-internal")

                with TestClient(
                    ClientAddressOverride(app, "127.0.0.1"),
                    raise_server_exceptions=False,
                ) as admin_client:
                    listing = admin_client.get(
                        "/api/admin/access/visitors",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    self.assertEqual(listing.status_code, 200)
                    listed = {row["client_ip"]: row for row in listing.json()}
                    self.assertEqual(listed["203.0.113.9"]["via_tunnel"], "cloudflare")
                    self.assertNotIn("127.0.0.1", listed)
                    stats = admin_client.get(
                        "/api/admin/access/stats-by-network",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    self.assertEqual(stats.status_code, 200)
                    interface_stats = {
                        row["interface_name"]: row["requests"]
                        for row in stats.json()["requests_by_interface"]
                    }
                    self.assertIn("Cloudflare Tunnel", interface_stats)
                    self.assertNotIn("Loopback Pseudo-Interface 1", interface_stats)
                    self.assertEqual(
                        admin_client.get("/admin", follow_redirects=False).status_code,
                        303,
                    )
                    self.assertEqual(admin_client.get("/admin/login").status_code, 200)

    def test_tunnel_history_keeps_old_links_out_of_default_access_view(self):
        interfaces = [{
            "name": "eth0",
            "network_type": "ethernet",
            "ipv4": ["192.168.1.1"],
            "ipv6": [],
            "is_up": True,
            "addresses": [{
                "family": "IPv4", "ip": "192.168.1.1",
                "netmask": "255.255.255.0", "broadcast": "192.168.1.255",
            }],
        }]
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "tunnel-state.json"
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "cloudflare"), \
                    patch.object(settings, "trusted_proxies", {"127.0.0.1/32", "::1/128"}), \
                    patch.object(settings, "public_access_url", ""), \
                    patch.object(tunnel_manager, "STATE_PATH", state_path), \
                    patch.object(tunnel_manager, "_observed_hostname", ""), \
                    patch("backend.app.main.get_interfaces", return_value=interfaces), \
                    patch("backend.app.services.network_inventory.get_interfaces", return_value=interfaces), \
                    patch("backend.app.main.start_inventory_monitor"), \
                    patch("backend.app.main.start_connection_monitor"), \
                    patch("backend.app.main.start_packet_monitor"), \
                    patch("backend.app.main.start_firewall_drop_monitor"):
                initialize_database()
                create_admin_if_missing(
                    "history-admin",
                    hash_password("a-secure-history-admin-password"),
                )
                with connection() as conn:
                    conn.execute(
                        "UPDATE users SET must_change_password = 0 WHERE username = ?",
                        ("history-admin",),
                    )
                token = create_access_token("history-admin", audience="admin")
                auth = {"Authorization": f"Bearer {token}"}

                self.assertEqual(tunnel_manager.current_tunnel_hostname(), "")
                state_path.write_text(
                    '{"mode": "cloudflare", "public_url": '
                    '"https://saved-state.trycloudflare.com"}',
                    encoding="utf-8",
                )
                self.assertEqual(
                    tunnel_manager.current_tunnel_hostname(),
                    "saved-state.trycloudflare.com",
                )
                state_path.unlink()

                with TestClient(
                    ClientAddressOverride(app, "127.0.0.1"),
                    raise_server_exceptions=False,
                    base_url="http://current-link.trycloudflare.com",
                ) as tunnel_client:
                    response = tunnel_client.get(
                        "/api/site/courses",
                        headers={"CF-Connecting-IP": "203.0.113.21"},
                    )
                    self.assertEqual(response.status_code, 200)

                with TestClient(
                    ClientAddressOverride(app, "192.168.1.50"),
                    raise_server_exceptions=False,
                    base_url="http://lan-overwrite.trycloudflare.com",
                ) as lan_client:
                    response = lan_client.get("/api/site/courses")
                    self.assertEqual(response.status_code, 200)

                self.assertEqual(
                    tunnel_manager.current_tunnel_hostname(),
                    "current-link.trycloudflare.com",
                )
                self.assertEqual(
                    tunnel_manager.note_tunnel_hostname(
                        "ignored.trycloudflare.com", "direct"
                    ),
                    "current-link.trycloudflare.com",
                )
                with connection() as conn:
                    lan_event = conn.execute(
                        "SELECT via_tunnel, tunnel_hostname FROM visitor_events "
                        "WHERE client_ip = '192.168.1.50' ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                self.assertEqual(lan_event["via_tunnel"], "direct")
                self.assertEqual(lan_event["tunnel_hostname"], "")

                self.assertTrue(record_visitor_event({
                    "timestamp": time.time() - 120,
                    "peer_ip": "127.0.0.1",
                    "client_ip": "203.0.113.88",
                    "dest_ip": "192.168.1.1",
                    "dest_port": 8000,
                    "interface_name": "eth0",
                    "network_type": "tunnel-public",
                    "ip_version": 4,
                    "layer": "HTTP",
                    "method": "GET",
                    "path": "/api/site/courses",
                    "status_code": 200,
                    "user_agent": "Old Tunnel Browser",
                    "portal": "site",
                    "via_tunnel": "cloudflare",
                    "tunnel_hostname": "old-link.trycloudflare.com",
                    "source": "visitor",
                    "device_id": "OLD-DEVICE-0001",
                }))

                with TestClient(
                    ClientAddressOverride(app, "127.0.0.1"),
                    raise_server_exceptions=False,
                ) as admin_client:
                    status = admin_client.get(
                        "/api/admin/access/tunnel-status", headers=auth,
                    )
                    self.assertEqual(status.status_code, 200)
                    self.assertEqual(
                        status.json()["current_hostname"],
                        "current-link.trycloudflare.com",
                    )

                    default_listing = admin_client.get(
                        "/api/admin/access/visitors", headers=auth,
                    )
                    self.assertEqual(default_listing.status_code, 200)
                    default_rows = {
                        row["client_ip"]: row for row in default_listing.json()
                    }
                    self.assertIn("203.0.113.21", default_rows)
                    self.assertIn("192.168.1.50", default_rows)
                    self.assertNotIn("203.0.113.88", default_rows)
                    self.assertEqual(
                        default_rows["203.0.113.21"]["tunnel_hostname"],
                        "current-link.trycloudflare.com",
                    )
                    self.assertTrue(default_rows["203.0.113.21"]["tunnel_current"])
                    self.assertEqual(
                        default_rows["192.168.1.50"]["via_tunnel"], "direct",
                    )
                    self.assertTrue(default_rows["192.168.1.50"]["tunnel_current"])

                    history_listing = admin_client.get(
                        "/api/admin/access/visitors?tunnel_scope=history",
                        headers=auth,
                    )
                    self.assertEqual(history_listing.status_code, 200)
                    history_rows = {
                        row["client_ip"]: row for row in history_listing.json()
                    }
                    self.assertIn("203.0.113.88", history_rows)
                    self.assertNotIn("203.0.113.21", history_rows)
                    self.assertNotIn("192.168.1.50", history_rows)
                    self.assertEqual(
                        history_rows["203.0.113.88"]["tunnel_hostname"],
                        "old-link.trycloudflare.com",
                    )
                    self.assertFalse(history_rows["203.0.113.88"]["tunnel_current"])

                    self.assertEqual(
                        admin_client.get(
                            "/api/admin/access/visitors/OLD-DEVICE-0001",
                            headers=auth,
                        ).status_code,
                        404,
                    )
                    old_detail = admin_client.get(
                        "/api/admin/access/visitors/OLD-DEVICE-0001"
                        "?tunnel_scope=history",
                        headers=auth,
                    )
                    self.assertEqual(old_detail.status_code, 200)
                    old_payload = old_detail.json()
                    self.assertEqual(old_payload["tunnel_scope"], "history")
                    self.assertTrue(old_payload["timeline"])
                    self.assertTrue(all(
                        event["tunnel_hostname"] == "old-link.trycloudflare.com"
                        for event in old_payload["timeline"]
                    ))

                    current_detail = admin_client.get(
                        "/api/admin/access/visitors/203.0.113.21",
                        headers=auth,
                    )
                    self.assertEqual(current_detail.status_code, 200)
                    self.assertTrue(all(
                        event["tunnel_hostname"] == "current-link.trycloudflare.com"
                        for event in current_detail.json()["timeline"]
                    ))

                    current_stats = admin_client.get(
                        "/api/admin/access/stats-by-network", headers=auth,
                    )
                    history_stats = admin_client.get(
                        "/api/admin/access/stats-by-network?tunnel_scope=history",
                        headers=auth,
                    )
                    self.assertEqual(current_stats.status_code, 200)
                    self.assertEqual(history_stats.status_code, 200)
                    self.assertTrue(current_stats.json()["visitors_by_network"])
                    self.assertTrue(history_stats.json()["visitors_by_network"])

    def test_tailscale_peer_is_recorded_as_vpn(self):
        tailscale_interfaces = [{
            "name": "tailscale0",
            "network_type": "vpn",
            "ipv4": ["100.100.0.1"],
            "ipv6": [],
            "is_up": True,
            "addresses": [{
                "family": "IPv4", "ip": "100.100.0.1",
                "netmask": "255.255.255.255",
            }],
        }]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "tailscale"), \
                    patch.object(settings, "trusted_proxies", set()), \
                    patch("backend.app.main.get_interfaces", return_value=tailscale_interfaces), \
                    patch("backend.app.services.network_inventory.get_interfaces", return_value=tailscale_interfaces), \
                    patch("backend.app.main.start_inventory_monitor"), \
                    patch("backend.app.main.start_connection_monitor"), \
                    patch("backend.app.main.start_packet_monitor"), \
                    patch("backend.app.main.start_firewall_drop_monitor"):
                initialize_database()
                with TestClient(
                    ClientAddressOverride(app, "100.64.1.2", "100.100.0.1"),
                    raise_server_exceptions=False,
                ) as client:
                    response = client.get("/api/site/courses")
                    self.assertEqual(response.status_code, 200)
                with connection() as conn:
                    row = conn.execute(
                        "SELECT client_ip, network_type, via_tunnel "
                        "FROM visitor_events WHERE client_ip = '100.64.1.2' "
                        "ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                self.assertEqual(row["client_ip"], "100.64.1.2")
                self.assertEqual(row["network_type"], "vpn")
                self.assertEqual(row["via_tunnel"], "tailscale")

    def test_excluded_host_and_non_routable_addresses_are_not_visitors(self):
        interfaces = [{
            "name": "eth0",
            "network_type": "ethernet",
            "ipv4": ["192.168.1.1"],
            "ipv6": [],
            "addresses": [{
                "family": "IPv4", "ip": "192.168.1.1",
                "netmask": "255.255.255.0", "broadcast": "192.168.1.255",
            }],
        }]
        excluded = (
            "192.168.1.1",
            "192.168.1.255",
            "127.0.0.1",
            "169.254.2.3",
            "224.0.0.1",
            "0.0.0.0",
        )
        with patch(
            "backend.app.services.network_inventory.get_interfaces",
            return_value=interfaces,
        ):
            for address in excluded:
                self.assertTrue(should_ignore_visitor_ip(address), address)
            self.assertFalse(should_ignore_visitor_ip("203.0.113.10"))
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch("backend.app.services.network_inventory.get_interfaces", return_value=interfaces):
                initialize_database()
                for index, address in enumerate(excluded):
                    self.assertFalse(analyze_visitor_event({
                        "timestamp": 1700000000.0 + index,
                        "peer_ip": address,
                        "client_ip": address,
                        "dest_ip": "192.168.1.1",
                        "layer": "TCP",
                    }))
                with connection() as conn:
                    count = conn.execute("SELECT COUNT(*) FROM visitor_events").fetchone()[0]
                self.assertEqual(count, 0)

    def test_syn_packet_to_closed_port_records_layer_three_event(self):
        class Packet:
            def __init__(self):
                self.values = {
                    IP: SimpleNamespace(src="192.168.56.30", dst="192.168.56.1"),
                    TCP: SimpleNamespace(flags=2, dport=65000),
                }

            def __contains__(self, layer):
                return layer in self.values

            def __getitem__(self, layer):
                return self.values[layer]

            def layers(self):
                return list(self.values)

        class IP:
            pass

        class IPv6:
            pass

        class TCP:
            pass

        class UDP:
            pass

        class ICMP:
            pass

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"):
                initialize_database()
                with patch(
                    "backend.app.services.packet_monitor._host_addresses",
                    return_value={"192.168.56.1"},
                ), patch(
                    "backend.app.services.packet_monitor.describe_connection",
                    return_value={
                        "interface_name": "vboxnet0",
                        "network_type": "vm-host-only",
                        "ip_version": 4,
                    },
                ), patch(
                    "backend.app.services.packet_monitor.is_ip_blocked",
                    return_value=False,
                ):
                    event = process_packet(Packet(), (IP, IPv6, TCP, UDP, ICMP), 1700000000.0)
                self.assertEqual(event["layer"], "PACKET")
                self.assertEqual(event["dest_port"], 65000)
                with connection() as conn:
                    stored = conn.execute(
                        "SELECT layer, dest_port FROM visitor_events WHERE layer = 'PACKET'"
                    ).fetchone()
                self.assertEqual((stored["layer"], stored["dest_port"]), ("PACKET", 65000))

    def test_existing_database_migrates_login_lockouts_and_learner_roles(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "legacy.db"
            with sqlite3.connect(database) as conn:
                conn.executescript(
                    """
                    CREATE TABLE users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        role TEXT NOT NULL CHECK(role IN ('admin', 'analyst')),
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE login_attempts (
                        username TEXT NOT NULL,
                        client_ip TEXT NOT NULL,
                        failed_count INTEGER NOT NULL DEFAULT 0,
                        locked_until REAL NOT NULL DEFAULT 0,
                        PRIMARY KEY (username, client_ip)
                    );
                    INSERT INTO login_attempts
                    (username, client_ip, failed_count, locked_until)
                    VALUES ('old-user', '192.0.2.10', 3, 0);
                    """
                )
            with patch.object(settings, "database_path", database):
                initialize_database()
                with connection() as conn:
                    old_lockout = conn.execute(
                        "SELECT failed_count FROM login_lockouts "
                        "WHERE username = 'old-user'"
                    ).fetchone()
                    event_columns = {
                        row["name"] for row in conn.execute("PRAGMA table_info(login_attempts)")
                    }
                self.assertEqual(old_lockout["failed_count"], 3)
                self.assertTrue({"user_agent", "success", "portal", "timestamp"} <= event_columns)

    def test_admin_login_and_role_boundaries(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"):
                create_admin_if_missing("test-admin", hash_password("a-secure-test-password"))
                with TestClient(ClientAddressOverride(app, "127.0.0.1")) as client:
                    self.assertEqual(client.get("/").status_code, 200)
                    self.assertEqual(
                        client.get("/admin", follow_redirects=False).headers["location"],
                        "/admin/login",
                    )
                    self.assertEqual(client.get("/api/admin/alerts").status_code, 401)
                    self.assertEqual(client.get("/api/admin/system/info").status_code, 401)
                    self.assertEqual(client.get("/api/admin/access/visitors").status_code, 401)
                    with TestClient(
                        ClientAddressOverride(app, "203.0.113.25")
                    ) as visitor_client:
                        missing = visitor_client.get("/api/non-existent-path")
                    self.assertEqual(missing.status_code, 404)
                    with connection() as conn:
                        not_found = conn.execute(
                            "SELECT status_code, peer_ip, client_ip, dest_port, "
                            "network_type, ip_version FROM access_logs "
                            "WHERE path = '/api/non-existent-path' ORDER BY id DESC LIMIT 1"
                        ).fetchone()
                    self.assertEqual(not_found["status_code"], 404)
                    self.assertTrue(not_found["peer_ip"])
                    self.assertTrue(not_found["dest_port"])
                    self.assertEqual(not_found["ip_version"], 4)

                    registration = client.post(
                        "/api/site/auth/register",
                        json={"username": "learner1", "password": "A-secure-learner-password-2026!"},
                    )
                    self.assertEqual(registration.status_code, 201)
                    learner_login = client.post(
                        "/api/site/auth/login",
                        json={"username": "learner1", "password": "A-secure-learner-password-2026!"},
                    )
                    self.assertEqual(learner_login.status_code, 200)
                    learner_token = learner_login.json()["access_token"]
                    self.assertEqual(
                        client.get("/admin", follow_redirects=False).headers["location"],
                        "/",
                    )
                    self.assertEqual(
                        client.get(
                            "/api/admin/alerts",
                            headers={"Authorization": f"Bearer {learner_token}"},
                        ).status_code,
                        403,
                    )
                    self.assertEqual(
                        client.get(
                            "/api/admin/access/visitors",
                            headers={"Authorization": f"Bearer {learner_token}"},
                        ).status_code,
                        403,
                    )
                    self.assertEqual(
                        client.get(
                            "/api/site/progress",
                            headers={"Authorization": f"Bearer {learner_token}"},
                        ).status_code,
                        200,
                    )

                    login = client.post(
                        "/api/admin/auth/login",
                        json={"username": "test-admin", "password": "a-secure-test-password"},
                    )
                    self.assertEqual(login.status_code, 200)
                    token = login.json()["access_token"]
                    changed = client.post(
                        "/api/admin/auth/change-password",
                        headers={"Authorization": f"Bearer {token}"},
                        json={
                            "current_password": "a-secure-test-password",
                            "new_password": "A-new-secure-test-password-2026!",
                        },
                    )
                    self.assertEqual(changed.status_code, 200)
                    info = client.get(
                        "/api/admin/system/info",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    self.assertEqual(info.status_code, 200)
                    self.assertEqual(info.json()["port"], 8000)
                    self.assertEqual(
                        client.get(
                            "/api/admin/alerts",
                            headers={"Authorization": f"Bearer {token}"},
                        ).status_code,
                        200,
                    )

    def test_access_log_and_failed_login_rule_alert(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"):
                with patch.object(settings, "failed_login_threshold", 2):
                    create_admin_if_missing("test-admin", hash_password("a-secure-test-password"))
                    with TestClient(
                        ClientAddressOverride(app, "203.0.113.25")
                    ) as visitor_client:
                        visitor_client.get("/api/health")
                        for _ in range(2):
                            result = visitor_client.post(
                                "/api/site/auth/login",
                                json={"username": "unknown-user", "password": "wrong-password"},
                            )
                            self.assertEqual(result.status_code, 401)

                    with TestClient(
                        ClientAddressOverride(app, "127.0.0.1")
                    ) as client:
                        with connection() as conn:
                            access_count = conn.execute(
                                "SELECT COUNT(*) FROM access_logs"
                            ).fetchone()[0]
                            failed_attempts = conn.execute(
                                "SELECT COUNT(*) FROM login_attempts WHERE success = 0"
                            ).fetchone()[0]
                        self.assertGreaterEqual(access_count, 3)
                        self.assertEqual(failed_attempts, 2)

                        login = client.post(
                            "/api/admin/auth/login",
                            json={"username": "test-admin", "password": "a-secure-test-password"},
                        )
                        token = login.json()["access_token"]
                        client.post(
                            "/api/admin/auth/change-password",
                            headers={"Authorization": f"Bearer {token}"},
                            json={
                                "current_password": "a-secure-test-password",
                                "new_password": "A-new-secure-test-password-2026!",
                            },
                        )
                        alerts = client.get(
                            "/api/admin/access/alerts",
                            headers={"Authorization": f"Bearer {token}"},
                        ).json()
                        self.assertTrue(any("failed login attempts" in item["message"] for item in alerts))

    def test_blocked_address_receives_plain_403(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"):
                with patch.object(settings, "whitelist_ips", set()):
                    set_blocked_ip("203.0.113.25", "test block")
                    with TestClient(
                        ClientAddressOverride(app, "203.0.113.25")
                    ) as client:
                        response = client.get("/api/health")
                        self.assertEqual(response.status_code, 403)
                        self.assertIn("Access blocked by SectorNova Security System", response.text)
                        with connection() as conn:
                            logged = conn.execute(
                                "SELECT status_code, blocked FROM access_logs "
                                "WHERE path = '/api/health' ORDER BY id DESC LIMIT 1"
                            ).fetchone()
                        self.assertEqual((logged["status_code"], logged["blocked"]), (403, 1))

    def test_five_failed_admin_logins_trigger_lockout(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"):
                with TestClient(ClientAddressOverride(app, "127.0.0.1")) as client:
                    responses = [
                        client.post(
                            "/api/admin/auth/login",
                            json={"username": "unknown-user", "password": "wrong-password"},
                        )
                        for _ in range(5)
                    ]
                    self.assertEqual([response.status_code for response in responses[:4]], [401] * 4)
                    self.assertEqual(responses[4].status_code, 429)
                    self.assertEqual(responses[4].headers.get("retry-after"), "900")

    def test_request_logging_masks_secrets_and_tracks_login(self):
        interfaces = [{
            "name": "eth0",
            "network_type": "ethernet",
            "ipv4": ["192.168.1.1"],
            "ipv6": [],
            "is_up": True,
            "addresses": [{
                "family": "IPv4", "ip": "192.168.1.1",
                "netmask": "255.255.255.0", "broadcast": "192.168.1.255",
            }],
        }]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "cloudflare"), \
                    patch.object(settings, "trusted_proxies", {"127.0.0.1/32", "::1/128"}), \
                    patch.object(settings, "admin_totp_secret", ""), \
                    patch("backend.app.main.get_interfaces", return_value=interfaces), \
                    patch("backend.app.services.network_inventory.get_interfaces", return_value=interfaces), \
                    patch("backend.app.main.start_inventory_monitor"), \
                    patch("backend.app.main.start_connection_monitor"), \
                    patch("backend.app.main.start_packet_monitor"), \
                    patch("backend.app.main.start_firewall_drop_monitor"):
                initialize_database()
                add_user(
                    "neo",
                    hash_password("SuperSecretSitePassword!"),
                    "user",
                )

                with TestClient(
                    ClientAddressOverride(app, "127.0.0.1"),
                    raise_server_exceptions=False,
                    base_url="https://current-link.trycloudflare.com",
                ) as tunnel_client:
                    response = tunnel_client.post(
                        "/api/site/auth/login?token=query-secret&safe=1",
                        headers={
                            "CF-Connecting-IP": "203.0.113.50",
                            "CF-Ray": "ray-12345",
                            "User-Agent": "AttackTest/1.0",
                            "Cookie": "site_access_token=cookie-secret",
                            "Authorization": "Bearer auth-secret",
                        },
                        json={
                            "username": "neo",
                            "password": "WrongSecretPassword!",
                            "totp_code": "123456",
                        },
                    )
                    self.assertEqual(response.status_code, 401)

                    success = tunnel_client.post(
                        "/api/site/auth/login",
                        headers={
                            "CF-Connecting-IP": "203.0.113.50",
                            "CF-Ray": "ray-12346",
                            "User-Agent": "AttackTest/1.0",
                            "Cookie": "site_access_token=cookie-secret",
                        },
                        json={
                            "username": "neo",
                            "password": "SuperSecretSitePassword!",
                        },
                    )
                    self.assertEqual(success.status_code, 200)
                    site_token = success.json()["access_token"]

                with TestClient(
                    ClientAddressOverride(app, "192.168.1.50"),
                    raise_server_exceptions=False,
                    base_url="http://192.168.1.1:8000",
                ) as lan_client:
                    lan_response = lan_client.get(
                        "/api/site/courses?token=lan-secret&x=1",
                        headers={
                            "CF-Connecting-IP": "203.0.113.99",
                            "CF-Ray": "lan-ray",
                            "User-Agent": "LanBrowser/1.0",
                            "Cookie": "site_access_token=lan-cookie",
                        },
                    )
                    self.assertEqual(lan_response.status_code, 200)

                with connection() as conn:
                    rows = [
                        dict(row) for row in conn.execute(
                            "SELECT * FROM request_logs ORDER BY id DESC LIMIT 4"
                        ).fetchall()
                    ]
                self.assertEqual(len(rows), 3)
                lan_row, success_row, failed_row = rows

                self.assertEqual(failed_row["client_ip"], "203.0.113.50")
                self.assertEqual(failed_row["host"], "current-link.trycloudflare.com")
                self.assertEqual(failed_row["method"], "POST")
                self.assertEqual(failed_row["path"], "/api/site/auth/login")
                self.assertIn("token=***", failed_row["query_string"])
                self.assertIn("safe=1", failed_row["query_string"])
                self.assertNotIn("query-secret", failed_row["query_string"])
                self.assertIn('"username":"neo"', failed_row["request_body"])
                self.assertIn('"password":"***"', failed_row["request_body"])
                self.assertIn('"totp_code":"***"', failed_row["request_body"])
                self.assertEqual(failed_row["status_code"], 401)
                self.assertGreaterEqual(failed_row["response_time_ms"], 0)
                self.assertEqual(failed_row["user_agent"], "AttackTest/1.0")
                self.assertEqual(failed_row["cf_ray"], "ray-12345")
                self.assertEqual(failed_row["login_result"], "failure")
                self.assertEqual(failed_row["attempted_username"], "neo")
                self.assertEqual(len(failed_row["request_id"]), 32)
                self.assertTrue(failed_row["timestamp_utc"].endswith("Z"))
                self.assertGreater(failed_row["request_size"], 0)
                self.assertGreater(failed_row["response_size"], 0)
                self.assertIn(
                    "Invalid username or password", failed_row["response_body"]
                )
                failed_request_headers = {
                    item["name"].lower(): item["value"]
                    for item in json.loads(failed_row["request_headers"])
                }
                self.assertEqual(failed_request_headers["cookie"], "***")
                self.assertEqual(failed_request_headers["authorization"], "***")
                self.assertIn("application/json", failed_request_headers["content-type"])
                failed_response_headers = {
                    item["name"].lower(): item["value"]
                    for item in json.loads(failed_row["response_headers"])
                }
                self.assertIn("application/json", failed_response_headers["content-type"])
                combined = " ".join(str(value) for value in failed_row.values())
                for secret in (
                    "WrongSecretPassword!",
                    "123456",
                    "query-secret",
                    "cookie-secret",
                    "auth-secret",
                ):
                    self.assertNotIn(secret, combined)

                self.assertEqual(success_row["login_result"], "success")
                self.assertEqual(success_row["attempted_username"], "neo")
                self.assertIn('"password":"***"', success_row["request_body"])
                self.assertNotIn(
                    "SuperSecretSitePassword!",
                    str(success_row["request_body"]),
                )
                self.assertIn('"access_token":"***"', success_row["response_body"])
                self.assertNotIn(site_token, str(success_row.values()))
                self.assertGreater(success_row["request_size"], 0)
                self.assertEqual(success_row["response_size"], len(success.content))
                success_response_headers = {
                    item["name"].lower(): item["value"]
                    for item in json.loads(success_row["response_headers"])
                }
                self.assertEqual(success_response_headers["set-cookie"], "***")
                self.assertNotEqual(
                    failed_row["request_id"], success_row["request_id"]
                )

                self.assertEqual(lan_row["client_ip"], "192.168.1.50")
                self.assertEqual(lan_row["host"], "192.168.1.1:8000")
                self.assertNotEqual(lan_row["client_ip"], "203.0.113.99")
                self.assertIn("token=***", lan_row["query_string"])
                self.assertIn("x=1", lan_row["query_string"])
                self.assertNotIn("lan-secret", str(lan_row.values()))
                self.assertEqual(lan_row["login_result"], "")
                self.assertEqual(lan_row["attempted_username"], "")
                self.assertEqual(lan_row["cf_ray"], "lan-ray")
                self.assertNotEqual(lan_row["request_id"], failed_row["request_id"])
                self.assertNotIn("lan-cookie", str(lan_row.values()))
                lan_request_headers = {
                    item["name"].lower(): item["value"]
                    for item in json.loads(lan_row["request_headers"])
                }
                self.assertEqual(lan_request_headers["cookie"], "***")
                self.assertEqual(lan_row["response_size"], len(lan_response.content))
                self.assertTrue(lan_row["response_body"].startswith("["))

    def test_traffic_capture_only_academy_excludes_admin_health_and_status(self):
        from backend.app.services.request_logging import (
            should_capture_client,
            should_capture_path,
        )

        self.assertFalse(should_capture_path("/api/health"))
        self.assertFalse(should_capture_path("/api/public-access/status"))
        self.assertFalse(should_capture_path("/api/whoami-debug"))
        self.assertFalse(should_capture_path("/api/other-system-endpoint"))
        self.assertFalse(should_capture_path("/openapi.json"))
        self.assertFalse(should_capture_path("/docs"))
        self.assertFalse(should_capture_path("/admin"))
        self.assertFalse(should_capture_path("/admin/traffic"))
        self.assertFalse(should_capture_path("/api/admin"))
        self.assertFalse(should_capture_path("/api/admin/traffic/logs"))
        self.assertTrue(should_capture_path("/"))
        self.assertTrue(should_capture_path("/courses/secure-foundations"))
        self.assertTrue(should_capture_path("/api/site/courses"))
        self.assertTrue(should_capture_path("/api/site/auth/login"))

        interfaces = [{
            "name": "eth0",
            "network_type": "ethernet",
            "ipv4": ["192.168.1.1"],
            "ipv6": [],
            "is_up": True,
            "addresses": [{
                "family": "IPv4", "ip": "192.168.1.1",
                "netmask": "255.255.255.0", "broadcast": "192.168.1.255",
            }],
        }]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "direct"), \
                    patch.object(settings, "trusted_proxies", set()), \
                    patch("backend.app.main.get_interfaces", return_value=interfaces), \
                    patch("backend.app.services.network_inventory.get_interfaces", return_value=interfaces), \
                    patch("backend.app.main.start_inventory_monitor"), \
                    patch("backend.app.main.start_connection_monitor"), \
                    patch("backend.app.main.start_packet_monitor"), \
                    patch("backend.app.main.start_firewall_drop_monitor"):
                initialize_database()
                self.assertFalse(should_capture_client("127.0.0.1"))
                self.assertFalse(should_capture_client("::1"))
                self.assertFalse(should_capture_client("192.168.1.1"))
                self.assertFalse(should_capture_client("unknown"))
                self.assertTrue(should_capture_client("192.168.1.50"))
                self.assertTrue(should_capture_client("203.0.113.50"))
                with TestClient(
                    ClientAddressOverride(app, "127.0.0.1"),
                    raise_server_exceptions=False,
                ) as local_client:
                    self.assertEqual(local_client.get("/api/health").status_code, 200)
                    self.assertEqual(
                        local_client.get("/api/admin/auth/config").status_code, 200
                    )
                    self.assertEqual(
                        local_client.get(
                            "/admin/login", follow_redirects=False
                        ).status_code,
                        200,
                    )
                    self.assertEqual(
                        local_client.get("/api/public-access/status").status_code, 200
                    )
                    self.assertEqual(
                        local_client.get("/api/site/courses").status_code, 200
                    )
                with connection() as conn:
                    local_paths = [
                        row["path"] for row in conn.execute(
                            "SELECT path FROM request_logs ORDER BY id"
                        ).fetchall()
                    ]
                self.assertEqual(local_paths, [])
                with TestClient(
                    ClientAddressOverride(app, "192.168.1.50"),
                    raise_server_exceptions=False,
                ) as visitor_client:
                    self.assertEqual(
                        visitor_client.get("/api/health").status_code, 200
                    )
                    self.assertIn(
                        visitor_client.get("/api/whoami-debug").status_code,
                        (200, 404),
                    )
                    self.assertEqual(
                        visitor_client.get("/api/site/courses").status_code, 200
                    )
                with connection() as conn:
                    rows = [
                        dict(row) for row in conn.execute(
                            "SELECT path, client_ip FROM request_logs ORDER BY id"
                        ).fetchall()
                    ]
                self.assertEqual(
                    rows,
                    [{"path": "/api/site/courses", "client_ip": "192.168.1.50"}],
                )

    def test_request_logging_skips_binary_and_preserves_streaming_and_downloads(self):
        from fastapi import FastAPI, Request as FastAPIRequest
        from fastapi.responses import FileResponse, Response, StreamingResponse
        from backend.app.services.request_logging import RequestLoggingMiddleware

        mini = FastAPI()

        @mini.get("/download")
        def download():
            return Response(
                content=b"\x89PNG\r\n\x1a\n" + b"\x00" * 64,
                media_type="image/png",
            )

        @mini.get("/large")
        def large():
            return Response(content="A" * 5000, media_type="text/plain")

        @mini.get("/stream")
        def stream():
            return StreamingResponse(
                iter([b"one-", b"two-", b"three"]), media_type="text/plain"
            )

        @mini.post("/upload")
        async def upload(request: FastAPIRequest):
            body = await request.body()
            return {"received": len(body)}

        @mini.post("/ignore-body")
        def ignore_body():
            return {"ok": True}

        @mini.get("/secret")
        def secret():
            return Response(
                content='{"access_token":"should-hide","password":"also-hide","safe":"visible"}',
                media_type="application/json",
            )

        mini.add_middleware(RequestLoggingMiddleware)
        with tempfile.TemporaryDirectory() as directory:
            file_payload = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 32
            file_path = Path(directory) / "artifact.bin"
            file_path.write_bytes(file_payload)

            @mini.get("/file")
            def file_download():
                return FileResponse(file_path, media_type="image/png")

            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "direct"), \
                    patch.object(settings, "trusted_proxies", set()):
                initialize_database()
                with TestClient(
                    ClientAddressOverride(mini, "203.0.113.5"),
                    raise_server_exceptions=False,
                ) as client:
                    download_response = client.get("/download")
                    self.assertEqual(
                        download_response.content,
                        b"\x89PNG\r\n\x1a\n" + b"\x00" * 64,
                    )
                    large_response = client.get("/large")
                    self.assertEqual(len(large_response.text), 5000)
                    stream_response = client.get("/stream")
                    self.assertEqual(stream_response.text, "one-two-three")
                    upload_body = b"\x00\x01\x02" * 100
                    upload_response = client.post(
                        "/upload",
                        content=upload_body,
                        headers={"Content-Type": "application/octet-stream"},
                    )
                    self.assertEqual(
                        upload_response.json(), {"received": len(upload_body)}
                    )
                    ignored_body = b"I" * 123
                    ignored_response = client.post(
                        "/ignore-body",
                        content=ignored_body,
                        headers={"Content-Type": "application/octet-stream"},
                    )
                    self.assertEqual(ignored_response.json(), {"ok": True})
                    file_response = client.get("/file")
                    self.assertEqual(file_response.content, file_payload)
                    secret_response = client.get("/secret")
                    self.assertEqual(
                        secret_response.json()["access_token"], "should-hide"
                    )
                with connection() as conn:
                    rows = [
                        dict(row) for row in conn.execute(
                            "SELECT * FROM request_logs ORDER BY id"
                        ).fetchall()
                    ]
                by_path = {row["path"]: row for row in rows}
                self.assertEqual(len(rows), 7)
                self.assertEqual(by_path["/download"]["response_body"], "")
                self.assertEqual(
                    by_path["/download"]["response_size"],
                    len(download_response.content),
                )
                self.assertEqual(by_path["/large"]["response_size"], 5000)
                self.assertEqual(
                    len(by_path["/large"]["response_body"].encode("utf-8")),
                    4096,
                )
                self.assertTrue(by_path["/large"]["response_body_truncated"])
                self.assertEqual(
                    by_path["/stream"]["response_body"], "one-two-three"
                )
                self.assertEqual(
                    by_path["/stream"]["response_size"], len("one-two-three")
                )
                self.assertEqual(by_path["/upload"]["request_body"], "")
                self.assertEqual(
                    by_path["/upload"]["request_size"], len(upload_body)
                )
                self.assertEqual(
                    by_path["/ignore-body"]["request_size"], len(ignored_body)
                )
                self.assertEqual(
                    by_path["/file"]["response_size"], len(file_payload)
                )
                self.assertEqual(by_path["/file"]["response_body"], "")
                self.assertEqual(by_path["/file"]["via_tunnel"], "direct")
                self.assertEqual(by_path["/file"]["host"], "testserver")
                secret_body = by_path["/secret"]["response_body"]
                self.assertEqual(secret_body.count("***"), 2)
                self.assertNotIn("should-hide", secret_body)
                self.assertNotIn("also-hide", secret_body)
                self.assertIn("visible", secret_body)

    def test_request_logging_saves_academy_host_and_via_with_each_request(self):
        from fastapi import FastAPI
        from backend.app.services.request_logging import RequestLoggingMiddleware

        mini = FastAPI()

        @mini.get("/api/site/courses")
        def courses():
            return {"courses": []}

        mini.add_middleware(RequestLoggingMiddleware)
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"):
                initialize_database()
                with patch.object(settings, "tunnel_mode", "cloudflare"), \
                        patch.object(
                            settings, "trusted_proxies", {"127.0.0.1/32"}
                        ):
                    with TestClient(
                        ClientAddressOverride(mini, "127.0.0.1"),
                        raise_server_exceptions=False,
                    ) as tunnel_client:
                        response = tunnel_client.get(
                            "/api/site/courses",
                            headers={
                                "Host": "academy-tunnel.trycloudflare.com",
                                "CF-Connecting-IP": "203.0.113.40",
                            },
                        )
                        self.assertEqual(response.status_code, 200)
                with patch.object(settings, "tunnel_mode", "direct"), \
                        patch.object(settings, "trusted_proxies", set()):
                    with TestClient(
                        ClientAddressOverride(mini, "192.168.1.50"),
                        raise_server_exceptions=False,
                    ) as lan_client:
                        response = lan_client.get(
                            "/api/site/courses",
                            headers={
                                "Host": "academy.local:8000",
                                "X-Forwarded-Host": "wrong.example",
                            },
                        )
                        self.assertEqual(response.status_code, 200)
                with connection() as conn:
                    rows = [
                        dict(row) for row in conn.execute(
                            "SELECT host, client_ip, via_tunnel "
                            "FROM request_logs ORDER BY id"
                        ).fetchall()
                    ]
                self.assertEqual(
                    rows,
                    [
                        {
                            "host": "academy-tunnel.trycloudflare.com",
                            "client_ip": "203.0.113.40",
                            "via_tunnel": "cloudflare",
                        },
                        {
                            "host": "academy.local:8000",
                            "client_ip": "192.168.1.50",
                            "via_tunnel": "direct",
                        },
                    ],
                )

    def test_traffic_logs_api_is_admin_only_and_supports_filters_and_retention(self):
        interfaces = [{
            "name": "eth0",
            "network_type": "ethernet",
            "ipv4": ["192.168.1.1"],
            "ipv6": [],
            "is_up": True,
            "addresses": [{
                "family": "IPv4", "ip": "192.168.1.1",
                "netmask": "255.255.255.0", "broadcast": "192.168.1.255",
            }],
        }]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "direct"), \
                    patch.object(settings, "trusted_proxies", set()), \
                    patch("backend.app.main.get_interfaces", return_value=interfaces), \
                    patch("backend.app.services.network_inventory.get_interfaces", return_value=interfaces), \
                    patch("backend.app.main.start_inventory_monitor"), \
                    patch("backend.app.main.start_connection_monitor"), \
                    patch("backend.app.main.start_packet_monitor"), \
                    patch("backend.app.main.start_firewall_drop_monitor"):
                initialize_database()
                add_user(
                    "traffic-admin",
                    hash_password("TrafficAdminPassword!"),
                    "admin",
                )
                add_user(
                    "traffic-learner",
                    hash_password("TrafficLearnerPassword!"),
                    "user",
                )
                admin_headers = {
                    "Authorization": f"Bearer {create_access_token('traffic-admin', audience='admin')}"
                }
                learner_headers = {
                    "Authorization": f"Bearer {create_access_token('traffic-learner', audience='site')}"
                }
                now = datetime.now(timezone.utc)
                old_ts = (now - timedelta(days=8)).isoformat(
                    timespec="milliseconds"
                ).replace("+00:00", "Z")
                new_ts = (now - timedelta(minutes=1)).isoformat(
                    timespec="milliseconds"
                ).replace("+00:00", "Z")

                def insert(
                    request_id,
                    timestamp,
                    *,
                    client_ip="203.0.113.10",
                    host="academy.example",
                    via_tunnel="cloudflare",
                    method="GET",
                    path="/api/site/courses",
                    query="",
                    status=200,
                    request_body="",
                    request_size=0,
                    response_body='{"ok":true}',
                    response_size=None,
                ):
                    record_request_log({
                        "request_id": request_id,
                        "timestamp_utc": timestamp,
                        "client_ip": client_ip,
                        "host": host,
                        "via_tunnel": via_tunnel,
                        "method": method,
                        "path": path,
                        "query_string": query,
                        "request_headers": "[]",
                        "request_body": request_body,
                        "body_truncated": 0,
                        "request_size": request_size,
                        "status_code": status,
                        "response_time_ms": 12.5,
                        "response_headers": "[]",
                        "response_body": response_body,
                        "response_body_truncated": 0,
                        "response_size": (
                            len(response_body.encode("utf-8"))
                            if response_size is None
                            else response_size
                        ),
                        "user_agent": "TestAgent/1.0",
                        "cf_ray": "",
                        "login_result": "",
                        "attempted_username": "",
                    })

                insert("old", old_ts, path="/api/site/old")
                insert(
                    "a",
                    new_ts,
                    request_body='{"query":"courses"}',
                    request_size=len('{"query":"courses"}'.encode("utf-8")),
                    response_body='{"courses":[]}',
                )
                insert(
                    "b",
                    new_ts,
                    client_ip="198.51.100.7",
                    host="10.226.225.169",
                    method="POST",
                    path="/api/site/auth/login",
                    query="token=***",
                    status=401,
                    request_body='{"username":"u","password":"***"}',
                    request_size=len(
                        '{"username":"u","password":"***"}'.encode("utf-8")
                    ),
                    response_body='{"detail":"Invalid username or password"}',
                )
                insert(
                    "legacy-missing",
                    new_ts,
                    host="",
                    via_tunnel="",
                    path="/api/site/legacy",
                    response_body="",
                    response_size=0,
                )
                insert(
                    "loopback-host",
                    new_ts,
                    client_ip="203.0.113.88",
                    host="127.0.0.1:8000",
                    path="/api/site/loopback-host",
                )
                insert(
                    "legacy-admin",
                    new_ts,
                    path="/api/admin/alerts",
                )
                insert(
                    "local-interface",
                    new_ts,
                    client_ip="192.168.1.1",
                    path="/api/site/courses",
                )
                insert(
                    "system-api",
                    new_ts,
                    path="/api/other-system-endpoint",
                )
                with TestClient(
                    ClientAddressOverride(app, "127.0.0.1"),
                    raise_server_exceptions=False,
                ) as client:
                    self.assertEqual(
                        client.get("/api/admin/traffic/logs").status_code, 401
                    )
                    self.assertEqual(
                        client.get(
                            "/api/admin/traffic/logs", headers=learner_headers
                        ).status_code,
                        403,
                    )
                    self.assertEqual(
                        client.get("/api/admin/traffic/stats").status_code, 401
                    )
                    response = client.get(
                        "/api/admin/traffic/logs", headers=admin_headers
                    )
                    self.assertEqual(response.status_code, 200)
                    payload = response.json()
                    self.assertEqual(
                        [log["request_id"] for log in payload["logs"]],
                        ["a", "b", "legacy-missing", "loopback-host"],
                    )
                    self.assertGreaterEqual(
                        payload["latest_id"], payload["logs"][-1]["id"]
                    )
                    self.assertIsInstance(payload["logs"][0]["request_headers"], list)
                    self.assertIsInstance(payload["logs"][0]["response_headers"], list)
                    by_request_id = {
                        log["request_id"]: log for log in payload["logs"]
                    }
                    self.assertEqual(
                        by_request_id["a"]["host"], "academy.example"
                    )
                    self.assertEqual(
                        by_request_id["a"]["via_tunnel"], "cloudflare"
                    )
                    self.assertTrue(by_request_id["a"]["size_captured"])
                    self.assertEqual(
                        by_request_id["a"]["request_size"],
                        len('{"query":"courses"}'.encode("utf-8")),
                    )
                    self.assertEqual(
                        by_request_id["a"]["response_size"],
                        len('{"courses":[]}'.encode("utf-8")),
                    )
                    self.assertEqual(
                        by_request_id["b"]["host"], "10.226.225.169"
                    )
                    self.assertEqual(
                        by_request_id["legacy-missing"]["host"], ""
                    )
                    self.assertEqual(
                        by_request_id["legacy-missing"]["via_tunnel"], ""
                    )
                    self.assertFalse(
                        by_request_id["legacy-missing"]["size_captured"]
                    )
                    self.assertEqual(
                        by_request_id["loopback-host"]["host"], ""
                    )
                    with connection() as conn:
                        remaining_ids = {
                            row["request_id"] for row in conn.execute(
                                "SELECT request_id FROM request_logs"
                            ).fetchall()
                        }
                    self.assertNotIn("old", remaining_ids)

                    filtered = client.get(
                        "/api/admin/traffic/logs",
                        headers=admin_headers,
                        params={
                            "ip": "198.51",
                            "method": "post",
                            "status": "4xx",
                            "path": "login",
                        },
                    ).json()
                    self.assertEqual(
                        [log["request_id"] for log in filtered["logs"]], ["b"]
                    )
                    host_filtered = client.get(
                        "/api/admin/traffic/logs",
                        headers=admin_headers,
                        params={"ip": "10.226.225.169"},
                    ).json()
                    self.assertEqual(
                        [log["request_id"] for log in host_filtered["logs"]],
                        ["b"],
                    )
                    future = (now + timedelta(hours=1)).isoformat().replace(
                        "+00:00", "Z"
                    )
                    ranged = client.get(
                        "/api/admin/traffic/logs",
                        headers=admin_headers,
                        params={"from": new_ts, "to": future},
                    ).json()
                    self.assertEqual(
                        [log["request_id"] for log in ranged["logs"]],
                        ["a", "b", "legacy-missing", "loopback-host"],
                    )
                    first_id = ranged["logs"][0]["id"]
                    incremental = client.get(
                        "/api/admin/traffic/logs",
                        headers=admin_headers,
                        params={"since_id": first_id},
                    ).json()
                    self.assertEqual(
                        [log["request_id"] for log in incremental["logs"]],
                        ["b", "legacy-missing", "loopback-host"],
                    )
                    not_found = client.get(
                        "/api/admin/traffic/logs",
                        headers=admin_headers,
                        params={"status": "404"},
                    ).json()
                    self.assertEqual(not_found["logs"], [])
                    self.assertEqual(
                        client.get(
                            "/api/admin/traffic/logs",
                            headers=admin_headers,
                            params={"status": "oops"},
                        ).status_code,
                        400,
                    )
                    stats = client.get(
                        "/api/admin/traffic/stats", headers=admin_headers
                    )
                    self.assertEqual(stats.status_code, 200)
                    self.assertIn("total_flows", stats.json())

    def test_response_body_masking_covers_header_text_and_truncated_json(self):
        from backend.app.services.request_logging import (
            sanitize_headers,
            sanitize_response_body,
        )

        header_text = sanitize_response_body(
            b"Authorization: Basic dXNlcjpwYXNz\nCookie: session=abc; theme=dark\nSet-Cookie: id=xyz; HttpOnly\nX-Api-Key: key-123\nsafe line",
            "text/plain",
        )
        self.assertIn("Authorization: ***", header_text)
        self.assertIn("Cookie: ***", header_text)
        self.assertIn("Set-Cookie: ***", header_text)
        self.assertIn("X-Api-Key: ***", header_text)
        self.assertIn("safe line", header_text)
        for secret in ("dXNlcjpwYXNz", "abc", "dark", "xyz", "key-123"):
            self.assertNotIn(secret, header_text)

        truncated = sanitize_response_body(
            b'{"token":"leak-me","password":"also-leak","note":"visible',
            "application/json",
        )
        self.assertNotIn("leak-me", truncated)
        self.assertNotIn("also-leak", truncated)
        self.assertIn("visible", truncated)

        otp_body = sanitize_response_body(
            b'{"otp":"123456","one_time_code":"654321",'
            b'"verification_code":"998877","note":"safe"}',
            "application/json",
        )
        self.assertNotIn("123456", otp_body)
        self.assertNotIn("654321", otp_body)
        self.assertNotIn("998877", otp_body)
        self.assertIn("safe", otp_body)

        headers = json.loads(sanitize_headers([
            ("Authorization", "Bearer secret-token"),
            ("Set-Cookie", "site_access_token=secret-cookie; HttpOnly"),
            ("Content-Type", "application/json"),
        ]))
        safe = {item["name"]: item["value"] for item in headers}
        self.assertEqual(safe["Authorization"], "***")
        self.assertEqual(safe["Set-Cookie"], "***")
        self.assertEqual(safe["Content-Type"], "application/json")

    def test_request_logging_error_does_not_break_request(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"), \
                    patch.object(settings, "tunnel_mode", "direct"), \
                    patch.object(settings, "trusted_proxies", set()), \
                    patch("backend.app.main.start_inventory_monitor"), \
                    patch("backend.app.main.start_connection_monitor"), \
                    patch("backend.app.main.start_packet_monitor"), \
                    patch("backend.app.main.start_firewall_drop_monitor"), \
                    patch(
                        "backend.app.services.request_logging.record_request_log",
                        side_effect=RuntimeError("log storage unavailable"),
                    ):
                initialize_database()
                with TestClient(app, raise_server_exceptions=False) as client:
                    response = client.get("/api/health")
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json(), {"status": "ok"})

    def test_alert_websocket_requires_admin_authentication(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(settings, "database_path", Path(directory) / "test.db"):
                with TestClient(app) as client:
                    with self.assertRaises(WebSocketDisconnect):
                        with client.websocket_connect("/api/admin/ws/alerts"):
                            pass


if __name__ == "__main__":
    unittest.main()
