import ml.ids2025  # noqa: F401  (must precede pandas/lightgbm on Windows)

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.app.core.config import settings
from backend.app.core.security import create_access_token, hash_password
from backend.app.db.database import (
    add_user,
    connection,
    create_admin_if_missing,
    initialize_database,
    set_blocked_ip,
)
from backend.app.main import app
from backend.app.services import tunnel_manager
from backend.app.services.access_control import active_connection_count
from backend.app.services.prevention_engine import apply_prevention
from backend.app.utils.client_ip import resolve_client_identity


class ClientAddressOverride:
    def __init__(self, application, client_ip, dest_ip="192.168.1.1", client_port=54321):
        self.application = application
        self.client_ip = client_ip
        self.dest_ip = dest_ip
        self.client_port = client_port

    async def __call__(self, scope, receive, send):
        if scope["type"] in {"http", "websocket"}:
            scope = dict(scope)
            scope["client"] = (self.client_ip, self.client_port)
            scope["server"] = (self.dest_ip, 8000)
        await self.application(scope, receive, send)


INTERFACES = [{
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


AUTO_BLOCK_POLICY = {
    "classes": {
        "Infiltration": {
            "threshold": 0.5,
            "high_confidence_action": "auto_block",
            "temporary_block_seconds": 900,
        },
    },
    "temporary_block_seconds": 900,
    "dry_run_default": False,
}


class AccessBlockingTests(unittest.TestCase):
    def _setup(self):
        directory = tempfile.TemporaryDirectory()
        stack = []
        patches = [
            patch.object(settings, "database_path", Path(directory.name) / "test.db"),
            patch.object(settings, "tunnel_mode", "direct"),
            patch.object(settings, "trusted_proxies", set()),
            patch.object(settings, "whitelist_ips", set()),
            patch.object(settings, "admin_ips", set()),
            patch.object(settings, "known_nat_gateways", set()),
            patch.object(tunnel_manager, "_observed_hostname", ""),
            patch("backend.app.main.get_interfaces", return_value=INTERFACES),
            patch("backend.app.services.network_inventory.get_interfaces", return_value=INTERFACES),
            patch("backend.app.main.start_inventory_monitor"),
            patch("backend.app.main.start_connection_monitor"),
            patch("backend.app.main.start_packet_monitor"),
            patch("backend.app.main.start_firewall_drop_monitor"),
        ]
        for item in patches:
            item.start()
            stack.append(item)
        self.addCleanup(lambda: [item.stop() for item in reversed(stack)])
        self.addCleanup(directory.cleanup)
        initialize_database()
        create_admin_if_missing("block-admin", hash_password("a-secure-block-admin-password"))
        with connection() as conn:
            conn.execute(
                "UPDATE users SET must_change_password = 0 WHERE username = ?",
                ("block-admin",),
            )
        self.headers = {
            "Authorization": f"Bearer {create_access_token('block-admin', audience='admin')}"
        }

    def _client(self, ip):
        return TestClient(ClientAddressOverride(app, ip), raise_server_exceptions=False)

    def _admin_post(self, client, path, payload):
        return client.post(path, headers=self.headers, json=payload)

    def test_block_takes_effect_on_open_page_api_and_static_without_refresh(self):
        self._setup()
        with self._client("127.0.0.1") as admin, \
                self._client("203.0.113.50") as guest, \
                self._client("203.0.113.51") as other:
            self.assertEqual(guest.get("/").status_code, 200)
            self.assertEqual(guest.get("/api/site/courses").status_code, 200)
            self.assertEqual(guest.get("/favicon.svg").status_code, 200)

            response = self._admin_post(
                admin,
                "/api/admin/prevention/blocked",
                {"ip": "203.0.113.50", "reason": "test block"},
            )
            self.assertEqual(response.status_code, 201)

            for path in ("/", "/api/site/courses", "/favicon.svg"):
                blocked = guest.get(path)
                self.assertEqual(blocked.status_code, 403, path)
                self.assertEqual(blocked.headers.get("x-access-blocked"), "1")
                self.assertIn("Access blocked by SectorNova Security System", blocked.text)
                self.assertEqual(blocked.headers.get("cache-control"), "no-store")

            # Other devices keep working normally.
            self.assertEqual(other.get("/api/site/courses").status_code, 200)
            self.assertEqual(other.get("/").status_code, 200)

            with connection() as conn:
                logged = conn.execute(
                    "SELECT status_code, blocked FROM access_logs "
                    "WHERE client_ip = ? AND path = '/api/site/courses' "
                    "ORDER BY id DESC LIMIT 1",
                    ("203.0.113.50",),
                ).fetchone()
            self.assertEqual((logged["status_code"], logged["blocked"]), (403, 1))

    def test_block_pushes_event_and_closes_live_status_websocket(self):
        self._setup()
        with self._client("127.0.0.1") as admin, self._client("203.0.113.52") as guest:
            with guest.websocket_connect("/api/ws/status") as websocket:
                initial = websocket.receive_json()
                self.assertEqual(initial["type"], "access_status")
                self.assertFalse(initial["blocked"])
                self.assertEqual(active_connection_count("203.0.113.52", "status"), 1)

                response = self._admin_post(
                    admin,
                    "/api/admin/prevention/blocked",
                    {"ip": "203.0.113.52", "reason": "live block"},
                )
                self.assertEqual(response.status_code, 201)
                pushed = websocket.receive_json()
                self.assertEqual(pushed["type"], "access_blocked")
                self.assertTrue(pushed["blocked"])
                self.assertEqual(pushed["ip"], "203.0.113.52")
                with self.assertRaises(WebSocketDisconnect) as closed:
                    websocket.receive_json()
                self.assertEqual(closed.exception.code, 4403)

            self.assertEqual(active_connection_count("203.0.113.52"), 0)
            with self.assertRaises(WebSocketDisconnect) as rejected:
                with guest.websocket_connect("/api/ws/status"):
                    pass
            self.assertEqual(rejected.exception.code, 4403)

    def test_whitelist_unblocks_transactionally_updates_status_and_prevents_reblock(self):
        self._setup()
        target = "203.0.113.60"
        with self._client("127.0.0.1") as admin, \
                self._client(target) as guest, \
                self._client("203.0.113.61") as other:
            self.assertEqual(guest.get("/api/site/courses").status_code, 200)
            response = self._admin_post(
                admin,
                "/api/admin/prevention/blocked",
                {"ip": target, "reason": "temporary investigation"},
            )
            self.assertEqual(response.status_code, 201)
            self.assertEqual(guest.get("/api/site/courses").status_code, 403)

            visitors = admin.get("/api/admin/access/visitors", headers=self.headers).json()
            listed = next(row for row in visitors if row["client_ip"] == target)
            self.assertEqual(listed["status"], "blocked")
            self.assertEqual(listed["blocked"], 1)

            whitelisted = self._admin_post(
                admin,
                "/api/admin/access/whitelist",
                {"ip": target, "reason": "trusted classroom device"},
            )
            self.assertEqual(whitelisted.status_code, 201)
            self.assertTrue(whitelisted.json()["whitelisted"])
            self.assertEqual(whitelisted.json()["status"], "allowed")
            self.assertGreaterEqual(whitelisted.json()["blocked_removed"], 1)

            with connection() as conn:
                self.assertIsNone(
                    conn.execute(
                        "SELECT 1 FROM blocked_ips WHERE ip = ?", (target,)
                    ).fetchone()
                )
                self.assertIsNotNone(
                    conn.execute(
                        "SELECT 1 FROM whitelist_ips WHERE ip = ?", (target,)
                    ).fetchone()
                )

            visitors = admin.get("/api/admin/access/visitors", headers=self.headers).json()
            listed = next(row for row in visitors if row["client_ip"] == target)
            self.assertEqual(listed["status"], "allowed")
            self.assertEqual(listed["blocked"], 0)
            self.assertEqual(listed["whitelisted"], 1)
            self.assertEqual(guest.get("/api/site/courses").status_code, 200)

            # Automatic ML/rule policy must never re-block a whitelisted address.
            decision = apply_prevention(
                target, "Infiltration", 0.99, AUTO_BLOCK_POLICY, dry_run=False
            )
            self.assertEqual(decision["executed"], "skipped_whitelisted")
            self.assertFalse(decision["blocked"])
            with connection() as conn:
                self.assertIsNone(
                    conn.execute(
                        "SELECT 1 FROM blocked_ips WHERE ip = ?", (target,)
                    ).fetchone()
                )

            manual = self._admin_post(
                admin,
                "/api/admin/prevention/blocked",
                {"ip": target, "reason": "should fail"},
            )
            self.assertEqual(manual.status_code, 409)
            self.assertEqual(guest.get("/api/site/courses").status_code, 200)
            self.assertEqual(other.get("/api/site/courses").status_code, 200)

    def test_manual_block_and_unblock_cycle_updates_access_and_status(self):
        self._setup()
        target = "203.0.113.70"
        with self._client("127.0.0.1") as admin, \
                self._client(target) as guest, \
                self._client("203.0.113.72") as other:
            self.assertEqual(guest.get("/api/site/courses").status_code, 200)

            for attempt in range(2):
                blocked = self._admin_post(
                    admin,
                    "/api/admin/prevention/blocked",
                    {"ip": target, "reason": f"malicious activity {attempt}"},
                )
                self.assertEqual(blocked.status_code, 201)
                self.assertEqual(guest.get("/api/site/courses").status_code, 403)

                listed = admin.get(
                    "/api/admin/prevention/blocked", headers=self.headers
                ).json()
                self.assertIn(target, [entry["ip"] for entry in listed])

                visitors = admin.get(
                    "/api/admin/access/visitors", headers=self.headers
                ).json()
                visitor = next(row for row in visitors if row["client_ip"] == target)
                self.assertEqual(visitor["status"], "blocked")
                self.assertEqual(visitor["blocked"], 1)
                self.assertEqual(visitor["blocked_addresses"], [target])

                detail = admin.get(
                    f"/api/admin/access/visitors/{target}", headers=self.headers
                ).json()
                self.assertEqual(detail["status"], "blocked")
                self.assertEqual(detail["blocked_addresses"], [target])

                removed = admin.delete(
                    f"/api/admin/prevention/blocked/{target}", headers=self.headers
                )
                self.assertEqual(removed.status_code, 200)
                self.assertTrue(removed.json()["removed"])
                self.assertEqual(guest.get("/api/site/courses").status_code, 200)

                listed = admin.get(
                    "/api/admin/prevention/blocked", headers=self.headers
                ).json()
                self.assertNotIn(target, [entry["ip"] for entry in listed])

                visitors = admin.get(
                    "/api/admin/access/visitors", headers=self.headers
                ).json()
                visitor = next(row for row in visitors if row["client_ip"] == target)
                self.assertEqual(visitor["status"], "allowed")
                self.assertEqual(visitor["blocked"], 0)
                self.assertEqual(visitor["blocked_addresses"], [])

                detail = admin.get(
                    f"/api/admin/access/visitors/{target}", headers=self.headers
                ).json()
                self.assertEqual(detail["status"], "allowed")
                self.assertEqual(detail["blocked_addresses"], [])

            self.assertEqual(other.get("/api/site/courses").status_code, 200)

    def test_whitelisted_address_cannot_be_blocked_until_whitelist_removed(self):
        self._setup()
        target = "203.0.113.71"
        with self._client("127.0.0.1") as admin, \
                self._client(target) as guest, \
                self._client("203.0.113.73") as other:
            self.assertEqual(guest.get("/api/site/courses").status_code, 200)
            whitelisted = self._admin_post(
                admin,
                "/api/admin/access/whitelist",
                {"ip": target, "reason": "trusted device"},
            )
            self.assertEqual(whitelisted.status_code, 201)

            refused = self._admin_post(
                admin,
                "/api/admin/prevention/blocked",
                {"ip": target, "reason": "attempt on whitelisted address"},
            )
            self.assertEqual(refused.status_code, 409)
            self.assertIn("whitelisted", refused.json()["detail"].lower())
            self.assertEqual(guest.get("/api/site/courses").status_code, 200)

            listed = admin.get(
                "/api/admin/prevention/blocked", headers=self.headers
            ).json()
            self.assertNotIn(target, [entry["ip"] for entry in listed])

            visitors = admin.get(
                "/api/admin/access/visitors", headers=self.headers
            ).json()
            visitor = next(row for row in visitors if row["client_ip"] == target)
            self.assertEqual(visitor["status"], "allowed")
            self.assertEqual(visitor["whitelisted"], 1)
            self.assertEqual(visitor["blocked"], 0)
            self.assertEqual(visitor["managed_whitelist_addresses"], [target])

            removed = admin.delete(
                f"/api/admin/access/whitelist/{target}", headers=self.headers
            )
            self.assertEqual(removed.status_code, 200)
            self.assertFalse(removed.json()["whitelisted"])

            visitors = admin.get(
                "/api/admin/access/visitors", headers=self.headers
            ).json()
            visitor = next(row for row in visitors if row["client_ip"] == target)
            self.assertEqual(visitor["whitelisted"], 0)
            self.assertEqual(visitor["managed_whitelist_addresses"], [])

            blocked = self._admin_post(
                admin,
                "/api/admin/prevention/blocked",
                {"ip": target, "reason": "now malicious"},
            )
            self.assertEqual(blocked.status_code, 201)
            self.assertEqual(guest.get("/api/site/courses").status_code, 403)
            self.assertEqual(
                admin.delete(
                    f"/api/admin/prevention/blocked/{target}", headers=self.headers
                ).status_code,
                200,
            )
            self.assertEqual(guest.get("/api/site/courses").status_code, 200)
            self.assertEqual(other.get("/api/site/courses").status_code, 200)

    def test_auto_block_notifies_and_invalidates_existing_sessions(self):
        self._setup()
        target = "203.0.113.80"
        add_user("learner80", hash_password("Learner-password-2026!"), "user")
        with self._client("127.0.0.1") as admin, self._client(target) as guest:
            login = guest.post(
                "/api/site/auth/login",
                json={"username": "learner80", "password": "Learner-password-2026!"},
            )
            self.assertEqual(login.status_code, 200)
            token = login.json()["access_token"]
            auth = {"Authorization": f"Bearer {token}"}
            self.assertEqual(guest.get("/api/site/auth/me", headers=auth).status_code, 200)

            with guest.websocket_connect("/api/ws/status") as websocket:
                self.assertEqual(websocket.receive_json()["type"], "access_status")
                decision = apply_prevention(
                    target, "Infiltration", 0.99, AUTO_BLOCK_POLICY, dry_run=False
                )
                self.assertEqual(decision["executed"], "blocked_temporary")
                pushed = websocket.receive_json()
                self.assertEqual(pushed["type"], "access_blocked")
                with self.assertRaises(WebSocketDisconnect) as closed:
                    websocket.receive_json()
                self.assertEqual(closed.exception.code, 4403)

            self.assertEqual(guest.get("/api/site/auth/me", headers=auth).status_code, 403)

            # Unblocking restores network access but the pre-block token stays invalid.
            removed = admin.delete(
                f"/api/admin/prevention/blocked/{target}", headers=self.headers
            )
            self.assertEqual(removed.status_code, 200)
            self.assertEqual(guest.get("/api/site/auth/me", headers=auth).status_code, 401)
            new_login = guest.post(
                "/api/site/auth/login",
                json={"username": "learner80", "password": "Learner-password-2026!"},
            )
            self.assertEqual(new_login.status_code, 200)
            new_token = new_login.json()["access_token"]
            self.assertEqual(
                guest.get(
                    "/api/site/auth/me",
                    headers={"Authorization": f"Bearer {new_token}"},
                ).status_code,
                200,
            )

    def test_admin_self_and_localhost_cannot_be_blocked(self):
        self._setup()
        with self._client("127.0.0.1") as admin:
            for address in ("127.0.0.1", "::1"):
                response = self._admin_post(
                    admin,
                    "/api/admin/prevention/blocked",
                    {"ip": address, "reason": "should fail"},
                )
                self.assertEqual(response.status_code, 409, address)
            self.assertFalse(set_blocked_ip("127.0.0.1", "direct attempt"))
            self.assertFalse(set_blocked_ip("::1", "direct attempt"))
        with connection() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0], 0
            )

    def test_forwarded_header_untrusted_peer_and_ipv4_mapped_ipv6(self):
        mapped = resolve_client_identity("::ffff:203.0.113.9", {}, set(), "direct")
        self.assertEqual(mapped.client_ip, "203.0.113.9")
        spoof = resolve_client_identity(
            "198.51.100.10",
            {"X-Forwarded-For": "203.0.113.9"},
            {"192.168.1.0/24"},
            "ngrok",
        )
        self.assertEqual(spoof.client_ip, "198.51.100.10")
        self.assertFalse(spoof.trusted_header)
        trusted = resolve_client_identity(
            "127.0.0.1",
            {"X-Forwarded-For": "203.0.113.9"},
            {"127.0.0.1/32"},
            "ngrok",
        )
        self.assertEqual(trusted.client_ip, "203.0.113.9")
        self.assertTrue(trusted.trusted_header)

        self._setup()
        target = "203.0.113.9"
        with self._client("127.0.0.1") as admin:
            self.assertEqual(
                self._admin_post(
                    admin,
                    "/api/admin/prevention/blocked",
                    {"ip": target, "reason": "mapped block"},
                ).status_code,
                201,
            )
        with self._client(f"::ffff:{target}") as mapped_client:
            response = mapped_client.get("/api/site/courses")
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.headers.get("x-access-blocked"), "1")


if __name__ == "__main__":
    unittest.main()
