"""Connection handling of server.py, over real WebSocket connections on localhost.

TLS and the Flask upload server are left out: importing server.py no longer starts
anything, and handle_client is served here on a free port without TLS.
"""
import asyncio
import base64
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
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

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


# client.py only needs tkinter to draw its window, and CI has no display or Tk.
with mock.patch.dict(sys.modules, {name: mock.MagicMock() for name in (
        "tkinter", "tkinter.scrolledtext", "tkinter.ttk", "tkinter.simpledialog",
        "tkinter.filedialog")}):
    import client


def public_pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


class User:
    """Signs messages the way the README and client.py do."""

    def __init__(self, name):
        self.name = name
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.counter = 0

    def signed(self, data, counter=None, key=None):
        if counter is None:
            counter = self.counter
            self.counter += 1
        signature = (key or self.key).sign(
            (json.dumps(data) + str(counter)).encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        return json.dumps({"type": "signed_data", "data": data, "counter": counter,
                           "signature": base64.b64encode(signature).decode()})

    def hello(self, **kwargs):
        return self.signed({"type": "hello", "username": self.name, "user_id": self.name + "-id",
                            "public_key": public_pem(self.key)}, **kwargs)

    def chat(self, message, sender=None, **kwargs):
        return self.signed({"type": "public_chat", "message": message,
                            "sender": sender or self.name}, **kwargs)


class ServerConnectionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        server.connected_clients.clear()
        server.last_counters.clear()
        self.handled = 0
        dispatch = server.dispatch

        async def counted(websocket, data):
            try:
                await dispatch(websocket, data)
            finally:
                self.handled += 1

        patcher = mock.patch.object(server, "dispatch", counted)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.server = await websockets.serve(server.handle_client, "localhost", 0)
        port = self.server.sockets[0].getsockname()[1]
        self.uri = f"ws://localhost:{port}"

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        server.connected_clients.clear()

    async def join(self, name):
        ws = await websockets.connect(self.uri)
        user = ws.user = User(name)
        await ws.send(user.hello())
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
        await alice.send(alice.user.chat("hi"))
        chat = await self.next_of_type(alice, "chat_message")
        self.assertEqual(chat["message"], "[Public] alice: hi")
        await self.until_listed("alice")
        users = await self.next_of_type(alice, "user_list")
        self.assertEqual([u["username"] for u in users["users"]], ["alice"])
        await alice.close()

    async def test_private_message_to_a_closed_client_keeps_the_sender(self):
        alice = await self.join("alice")
        self.add_dead_client("bob")
        await alice.send(alice.user.signed({"type": "private_chat", "recipient": "bob",
                                 "message": "hi", "sender": "alice"}))
        await self.until_listed("alice")
        # alice's connection still works.
        await alice.send(alice.user.signed({"type": "list_members"}))
        users = await self.next_of_type(alice, "user_list")
        self.assertEqual([u["username"] for u in users["users"]], ["alice"])
        await alice.close()

    async def test_malformed_frames_do_not_end_the_connection(self):
        alice = await self.join("alice")
        for frame in ["not json", "[]", json.dumps({"type": "signed_data", "data": "x"}),
                      alice.user.signed({}),
                      alice.user.signed({"type": "hello", "username": "x", "user_id": "x",
                                         "public_key": "not a key"})]:
            await alice.send(frame)
        await alice.send(alice.user.chat("still here"))
        chat = await self.next_of_type(alice, "chat_message")
        self.assertEqual(chat["message"], "[Public] alice: still here")
        self.assertEqual(self.listed(), ["alice"])
        await alice.close()


    async def send_handled(self, ws, frame):
        """Send a frame and wait until the server has finished handling it."""
        before = self.handled
        await ws.send(frame)
        for _ in range(200):
            if self.handled > before:
                return
            await asyncio.sleep(0.01)
        self.fail("frame was not handled")

    async def only_chat(self, listener, *frames):
        """Send (websocket, frame) pairs, then return every chat ``listener`` got."""
        for ws, frame in frames:
            await self.send_handled(ws, frame)
        await listener.send(listener.user.chat("end"))
        chats = []
        while not chats or not chats[-1].endswith(": end"):
            chats.append((await self.next_of_type(listener, "chat_message"))["message"])
        return chats[:-1]

    async def test_unsigned_forged_and_altered_messages_are_dropped(self):
        alice, mallory = await self.join("alice"), await self.join("mallory")
        unsigned = json.dumps({"type": "signed_data", "counter": 50, "signature": "",
                               "data": {"type": "public_chat", "message": "a", "sender": "alice"}})
        wrong_key = mallory.user.chat("b", counter=51, key=alice.user.key)
        altered = json.loads(mallory.user.chat("c", counter=52))
        altered["data"]["message"] = "changed"
        bad_counter = json.loads(mallory.user.chat("d", counter=53))
        bad_counter["counter"] = 54
        chats = await self.only_chat(
            alice, (mallory, unsigned), (mallory, wrong_key),
            (mallory, json.dumps(altered)), (mallory, json.dumps(bad_counter)))
        self.assertEqual(chats, [])
        # A rejected message must not use up the sender's counter.
        self.assertEqual(await self.only_chat(alice, (mallory, mallory.user.chat("ok"))),
                         ["[Public] mallory: ok"])
        await alice.close()
        await mallory.close()

    async def test_sender_is_the_registered_user_not_the_claimed_name(self):
        alice, mallory = await self.join("alice"), await self.join("mallory")
        public = mallory.user.chat("hi", sender="alice")
        private = mallory.user.signed({"type": "private_chat", "recipient": "alice",
                                       "message": "hi", "sender": "bob"})
        chats = await self.only_chat(alice, (mallory, public), (mallory, private))
        self.assertEqual(chats, ["[Public] mallory: hi", "[Private] mallory: hi"])
        await alice.close()
        await mallory.close()

    async def test_replayed_message_is_dropped(self):
        alice, bob = await self.join("alice"), await self.join("bob")
        frame = bob.user.chat("pay 5")
        self.assertEqual(await self.only_chat(alice, (bob, frame), (bob, frame)),
                         ["[Public] bob: pay 5"])
        await alice.close()
        await bob.close()

    async def test_replayed_hello_cannot_register_after_a_disconnect(self):
        bob = User("bob")
        frame = bob.hello()
        first = await websockets.connect(self.uri)
        await first.send(frame)
        await self.until_listed("bob")
        await first.close()
        await self.until_listed()
        replay = await websockets.connect(self.uri)
        await self.send_handled(replay, frame)
        self.assertEqual(self.listed(), [])
        # The real user reconnects with the same key and the next counter.
        await replay.send(bob.hello())
        await self.until_listed("bob")
        await replay.close()

    async def test_messages_before_hello_are_dropped(self):
        alice = await self.join("alice")
        stranger = await websockets.connect(self.uri)
        self.assertEqual(await self.only_chat(alice, (stranger, User("x").chat("hi"))), [])
        await stranger.close()
        await alice.close()

    async def test_hello_signed_by_another_key_or_with_a_non_rsa_key_is_refused(self):
        bob, other = User("bob"), User("other")
        ws = await websockets.connect(self.uri)
        await self.send_handled(ws, bob.hello(key=other.key))
        ec_key = ec.generate_private_key(ec.SECP256R1())
        await self.send_handled(ws, bob.signed({
            "type": "hello", "username": "bob", "user_id": "1", "public_key": public_pem(ec_key)}))
        self.assertEqual(self.listed(), [])
        await ws.close()

    async def test_a_name_in_use_is_refused_and_keeps_the_first_user(self):
        alice = await self.join("alice")
        for name in ("alice", " ALICE ", "\uff41lice", "!!"):
            with self.subTest(name=name):
                ws = await websockets.connect(self.uri)
                await ws.send(User(name).hello())
                refusal = await self.next_of_type(ws, "chat_message")
                self.assertIn("already in use", refusal["message"])
                await asyncio.wait_for(ws.wait_closed(), 2)
                self.assertEqual(self.listed(), ["alice"])
        await alice.close()

    async def test_only_files_uploaded_here_are_offered_to_the_recipient(self):
        alice, bob = await self.join("alice"), await self.join("bob")
        url = server.app.test_client().post("/upload", data={
            "file": (io.BytesIO(b"x"), "a.pdf")}, content_type="multipart/form-data").json["url"]

        def offer(file_url):
            return bob.user.signed({"type": "file_transfer", "recipient": "alice", "sender": "bob",
                                    "file_url": file_url, "file_name": "a.pdf"})

        for bad in ("http://127.0.0.1:9/admin", server.FILES_URL + "0" * 32, server.FILES_URL + "../x",
                    url + "/delete", None):
            await self.send_handled(bob, offer(bad))
        await self.send_handled(bob, offer(url))
        self.assertEqual(await self.next_of_type(alice, "file_transfer"), {
            "type": "file_transfer", "file_url": url, "sender": "bob", "file_name": "a.pdf"})
        await alice.close()
        await bob.close()

    async def test_messages_signed_by_client_py_are_accepted(self):
        gui = client.ChatGUI.__new__(client.ChatGUI)
        gui.username, gui.user_id = "carol", "carol-id"
        gui.websocket = await websockets.connect(self.uri)
        await gui.send_hello()
        await gui.send_chat("caf\u00e9")
        chat = await self.next_of_type(gui.websocket, "chat_message")
        self.assertEqual(chat["message"], "[Public] carol: caf\u00e9")
        await gui.websocket.close()


class FlaskConfigTests(unittest.TestCase):
    def test_upload_limit_is_set_before_any_request(self):
        self.assertEqual(server.app.config["MAX_CONTENT_LENGTH"], 15 * 1024 * 1024)

    def test_oversized_upload_is_rejected(self):
        client = server.app.test_client()
        body = b"x" * (15 * 1024 * 1024 + 1)
        response = client.post("/upload", data={"file": (io.BytesIO(body), "big.txt")},
                               content_type="multipart/form-data")
        self.assertEqual(response.status_code, 413)


class FileStorageTests(unittest.TestCase):
    def setUp(self):
        self.http = server.app.test_client()

    def upload(self, name, body):
        response = self.http.post("/upload", data={"file": (io.BytesIO(body), name)},
                                  content_type="multipart/form-data")
        self.assertEqual(response.status_code, 200)
        return response.json["url"].removeprefix("http://localhost:5001")

    def get(self, path):
        with self.http.get(path) as response:
            return response.status_code, response.data

    def test_same_name_uploads_do_not_replace_each_other(self):
        first, second = self.upload("report.pdf", b"one"), self.upload("report.pdf", b"two")
        self.assertRegex(first, r"^/files/[0-9a-f]{32}\.pdf$")
        self.assertEqual(self.get(first), (200, b"one"))
        self.assertEqual(self.get(second), (200, b"two"))

    def test_a_file_can_be_downloaded_once(self):
        path = self.upload("a.txt", b"x")
        self.assertEqual(self.http.head(path).status_code, 200)
        self.assertEqual(self.get(path), (200, b"x"))
        self.assertEqual(self.get(path)[0], 404)

    def test_unusual_names_are_stored(self):
        for name in ("....", "no extension", "x.tar.gz", "a.p/df", "r\u00e9sum\u00e9.PDF", "x." + "y" * 50):
            with self.subTest(name=name):
                path = self.upload(name, b"x")
                self.assertEqual(self.get(path), (200, b"x"))

    def test_delete(self):
        path = self.upload("a.txt", b"x")
        self.assertEqual(self.http.post(path + "/delete").status_code, 200)
        self.assertEqual(self.http.post(path + "/delete").status_code, 404)
        self.assertEqual(self.http.post("/files/server.key/delete").status_code, 404)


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
