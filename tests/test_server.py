"""Connection handling of server.py, over real WebSocket connections on localhost.

TLS and the Flask upload server are left out: importing server.py no longer starts
anything, and handle_client is served here on a free port without TLS.
"""
import asyncio
import contextlib
import io
import json
import os
import shutil
import ssl
import sys
import tempfile
import unittest
from unittest import mock

import websockets
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

# server.py creates its upload folder in the working directory on import.
_cwd = os.getcwd()
_tmp = tempfile.TemporaryDirectory()
os.chdir(_tmp.name)
try:
    import server
finally:
    os.chdir(_cwd)


def public_pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def signed(data):
    return json.dumps({"type": "signed_data", "data": data, "counter": 0, "signature": ""})


class ServerConnectionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        server.connected_clients.clear()
        self.server = await websockets.serve(server.handle_client, "localhost", 0)
        port = self.server.sockets[0].getsockname()[1]
        self.uri = f"ws://localhost:{port}"

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        server.connected_clients.clear()

    async def join(self, name):
        ws = await websockets.connect(self.uri)
        await ws.send(signed({"type": "hello", "username": name, "user_id": name + "-id",
                              "public_key": public_pem()}))
        for _ in range(200):
            if name in self.listed():
                return ws
            await asyncio.sleep(0.01)
        self.fail(f"{name} was not listed")

    async def until_listed(self, *names):
        for _ in range(200):
            if sorted(c["username"] for c in server.connected_clients.values()) == sorted(names):
                return
            await asyncio.sleep(0.01)
        self.fail(f"listed {self.listed()}, expected {sorted(names)}")

    def listed(self):
        return sorted(c["username"] for c in server.connected_clients.values())

    async def next_of_type(self, ws, kind):
        while True:
            message = json.loads(await asyncio.wait_for(ws.recv(), 2))
            if message["type"] == kind:
                return message

    async def test_clean_disconnect_removes_the_client(self):
        alice = await self.join("alice")
        bob = await self.join("bob")
        await bob.close()
        await self.until_listed("alice")
        users = await self.next_of_type(alice, "user_list")
        while [u["username"] for u in users["users"]] != ["alice"]:
            users = await self.next_of_type(alice, "user_list")
        await alice.close()

    def add_dead_client(self, name):
        """List a client whose connection is already closed but not yet removed,
        as happens when a send races with that client's disconnect."""
        class Closed:
            async def send(self, _):
                raise websockets.ConnectionClosed(None, None)
        dead = Closed()
        server.connected_clients["dead-" + name] = {
            "websocket": dead, "username": name, "user_id": name + "-id", "public_key": None}
        return dead

    async def test_broadcast_to_a_closed_client_keeps_the_sender(self):
        alice = await self.join("alice")
        self.add_dead_client("bob")
        await alice.send(signed({"type": "public_chat", "message": "hi", "sender": "alice"}))
        chat = await self.next_of_type(alice, "chat_message")
        self.assertEqual(chat["message"], "[Public] alice: hi")
        await self.until_listed("alice")
        users = await self.next_of_type(alice, "user_list")
        self.assertEqual([u["username"] for u in users["users"]], ["alice"])
        await alice.close()

    async def test_private_message_to_a_closed_client_keeps_the_sender(self):
        alice = await self.join("alice")
        self.add_dead_client("bob")
        await alice.send(signed({"type": "private_chat", "recipient": "bob",
                                 "message": "hi", "sender": "alice"}))
        await self.until_listed("alice")
        # alice's connection still works.
        await alice.send(signed({"type": "list_members"}))
        users = await self.next_of_type(alice, "user_list")
        self.assertEqual([u["username"] for u in users["users"]], ["alice"])
        await alice.close()

    async def test_malformed_frames_do_not_end_the_connection(self):
        alice = await self.join("alice")
        for frame in ["not json", "[]", json.dumps({"type": "signed_data", "data": "x"}),
                      signed({}),
                      signed({"type": "hello", "username": "x", "user_id": "x",
                              "public_key": "not a key"})]:
            await alice.send(frame)
        await alice.send(signed({"type": "public_chat", "message": "still here", "sender": "alice"}))
        chat = await self.next_of_type(alice, "chat_message")
        self.assertEqual(chat["message"], "[Public] alice: still here")
        self.assertEqual(self.listed(), ["alice"])
        await alice.close()


class FlaskConfigTests(unittest.TestCase):
    def test_upload_limit_is_set_before_any_request(self):
        self.assertEqual(server.app.config["MAX_CONTENT_LENGTH"], 15 * 1024 * 1024)

    def test_oversized_upload_is_rejected(self):
        client = server.app.test_client()
        body = b"x" * (15 * 1024 * 1024 + 1)
        response = client.post("/upload", data={"file": (io.BytesIO(body), "big.txt")},
                               content_type="multipart/form-data")
        self.assertEqual(response.status_code, 413)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class KeyPasswordTests(unittest.TestCase):
    def setUp(self):
        self.cwd = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def test_password_comes_from_the_environment_or_is_random(self):
        configured = os.urandom(8).hex()
        with mock.patch.dict(os.environ, {"SERVER_KEY_PASSWORD": configured}):
            self.assertEqual(server.key_password(), configured)
        with mock.patch.dict(os.environ, {}, clear=True):
            first, second = server.key_password(), server.key_password()
        self.assertNotEqual(first, second)
        self.assertGreaterEqual(len(first), 32)

    def test_key_from_another_password_is_regenerated(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            server.prepare_ssl_context(os.urandom(8).hex())
            with open("server.key", "rb") as f:
                old_key = f.read()
            context = server.prepare_ssl_context(os.urandom(8).hex())
        self.assertIsInstance(context, ssl.SSLContext)
        with open("server.key", "rb") as f:
            self.assertNotEqual(f.read(), old_key)
        self.assertFalse(os.path.exists("temp_server.key"))


if __name__ == "__main__":
    unittest.main()
