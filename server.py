import os
import subprocess
import asyncio
import websockets
import json
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.backends import default_backend
from datetime import datetime
import ssl
import signal
import re
import unicodedata
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import threading
import stat
import secrets
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from werkzeug.serving import run_simple  # Import run_simple

WEBSOCKET_HOST = "localhost"
WEBSOCKET_PORT = 8766

# Group 11
## Ge Wang | a1880714
## Yong Yue Beh | a1843874
## Liew Yi Hui | a1907230
## Mustafa Jamale | a1863981

connected_clients = {}

# Highest counter accepted from each public key fingerprint. Kept after a disconnect,
# so a recorded hello cannot be replayed on a new connection.
last_counters = {}

# Flask app setup
app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

# Limit uploads to 15MB. This has to be set before a request is parsed: setting it
# inside the upload view left the first upload unlimited.
app.config['MAX_CONTENT_LENGTH'] = 15 * 1024 * 1024

# Absolute, because Flask resolves a relative folder against this file's directory while
# file.save() uses the working directory: started from elsewhere, every download was a 404.
UPLOAD_FOLDER = os.path.abspath('uploads')
FILES_URL = "http://localhost:5001/files/"
STORED_NAME = re.compile(r'[0-9a-f]{32}(\.[a-z0-9]{1,10})?')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Set permissions to 755 (rwxr-xr-x)
os.chmod(UPLOAD_FOLDER, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR | 
                   stat.S_IRGRP | stat.S_IXGRP | 
                   stat.S_IROTH | stat.S_IXOTH)

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400

    file = request.files['file']
    
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400
    
    # Store under a random name. The cleaned-up original name dropped the dot of the
    # extension, could be empty, and let a second "report.pdf" replace the first one
    # before its recipient had downloaded it.
    extension = os.path.splitext(file.filename)[1].lower()
    stored = secrets.token_hex(16)
    if STORED_NAME.fullmatch(stored + extension):
        stored += extension
    file.save(os.path.join(UPLOAD_FOLDER, stored))

    # Return a URL that points to the uploaded file
    return jsonify({"url": FILES_URL + stored}), 200

def stored_path(filename):
    """Path of an existing upload, or None for any name this server did not issue."""
    if not STORED_NAME.fullmatch(filename):
        return None
    path = os.path.join(UPLOAD_FOLDER, filename)
    return path if os.path.isfile(path) else None

@app.route('/files/<filename>', methods=['GET'])
def download_file(filename):
    file_path = stored_path(filename)
    if file_path is None:
        return jsonify({"status": "error", "message": "File not found"}), 404
    response = send_from_directory(UPLOAD_FOLDER, filename)

    # Clean up the file after sending it. Flask also routes HEAD here, which sends nothing.
    if request.method == 'GET':
        # In passthrough mode Werkzeug hands over the bare file and never runs close
        # callbacks, so downloaded files used to stay on the server.
        response.direct_passthrough = False

        @response.call_on_close
        def cleanup_file():
            if os.path.exists(file_path):
                os.remove(file_path)

    return response

@app.route('/files/<filename>/delete', methods=['POST'])
def delete_file(filename):
    file_path = stored_path(filename)
    if file_path is None:
        return jsonify({"status": "error", "message": "File not found"}), 404
    os.remove(file_path)
    return jsonify({"status": "success", "message": "File deleted"}), 200

def run_flask():
    # The Werkzeug debugger serves an interactive Python console on errors, so it
    # stays off: anyone who can reach the port and the PIN could run code.
    run_simple('localhost', 5001, app, use_reloader=False, use_debugger=False)

# WebSocket server setup
def sanitize_input(input_string):
    return re.sub(r'[^\w\s]', '', input_string)

def encrypt_private_key(private_key, password):
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    key = kdf.derive(password.encode())
    iv = os.urandom(12)  # GCM requires a 12-byte IV
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padder = sym_padding.PKCS7(algorithms.AES.block_size).padder()
    padded_data = padder.update(private_key) + padder.finalize()
    encrypted_private_key = encryptor.update(padded_data) + encryptor.finalize()
    return salt + iv + encryptor.tag + encrypted_private_key

def decrypt_private_key(encrypted_private_key, password):
    salt = encrypted_private_key[:16]
    iv = encrypted_private_key[16:28]
    tag = encrypted_private_key[28:44]
    encrypted_data = encrypted_private_key[44:]
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    key = kdf.derive(password.encode())
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    decrypted_padded_data = decryptor.update(encrypted_data) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(algorithms.AES.block_size).unpadder()
    private_key = unpadder.update(decrypted_padded_data) + unpadder.finalize()
    return private_key

# Generate SSL/TLS certificates if they don't exist
def generate_ssl_certificates(password):
    cert_file = "server.crt"
    key_file = "server.key"
    if not os.path.exists(cert_file) or not os.path.exists(key_file):
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:4096",
            "-keyout", key_file, "-out", cert_file, "-days", "365", "-nodes",
            "-subj", "/CN=localhost"
        ],check=True)
        with open(key_file, 'rb') as f:
            private_key = f.read()
        encrypted_private_key = encrypt_private_key(private_key, password)
        with open(key_file, 'wb') as f:
            f.write(encrypted_private_key)
        print("SSL/TLS certificates generated and private key encrypted.")

# Cleanup function to delete server certificate and key files
def cleanup():
    cert_file = "server.crt"
    key_file = "server.key"
    if os.path.exists(cert_file):
        os.remove(cert_file)
    if os.path.exists(key_file):
        os.remove(key_file)
    print("SSL/TLS certificates removed.")

def load_ssl_context(password):
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with open("server.key", 'rb') as f:
        encrypted_private_key = f.read()
    private_key = decrypt_private_key(encrypted_private_key, password)
    
    # Write the decrypted private key to a temporary file
    temp_key_file = "temp_server.key"
    with open(temp_key_file, 'wb') as f:
        f.write(private_key)
    
    ssl_context.load_cert_chain(certfile="server.crt", keyfile=temp_key_file)
    
    # Remove the temporary file after loading the SSL context
    os.remove(temp_key_file)
    
    return ssl_context

async def handle_client(websocket):
    try:
        async for message in websocket:
            try:
                data = json.loads(message)
            except json.JSONDecodeError:
                # One malformed frame used to end the whole connection.
                continue
            if not isinstance(data, dict) or not isinstance(data.get('data'), dict):
                continue
            try:
                await dispatch(websocket, data)
            except (AttributeError, KeyError, TypeError, ValueError) as e:
                # A message with missing fields or a bad key is dropped, not fatal.
                print(f"Ignored malformed message: {type(e).__name__}")
    except websockets.ConnectionClosed:
        pass
    finally:
        # A client that closes cleanly ends the loop without an exception, so the
        # cleanup has to run here. It used to run only on ConnectionClosed, which
        # left the client listed after a normal disconnect.
        if remove_client(websocket):
            await broadcast_user_list()

def signature_is_valid(public_key, data):
    """Check the client's RSA-PSS signature over the JSON ``data`` plus the counter."""
    message = json.dumps(data['data']) + str(data['counter'])
    try:
        public_key.verify(
            base64.b64decode(data['signature']),
            message.encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256()
        )
    except InvalidSignature:
        return False
    return True

def accept_signed(public_key, fingerprint, data):
    """True if the message is signed by this key and its counter was not used before."""
    counter = data['counter']
    if type(counter) is not int or counter <= last_counters.get(fingerprint, -1):
        return False
    if not signature_is_valid(public_key, data):
        return False
    last_counters[fingerprint] = counter
    return True

def find_client(websocket):
    """Return ``(fingerprint, client)`` registered on this connection, or ``(None, None)``."""
    for fingerprint, client in connected_clients.items():
        if client['websocket'] is websocket:
            return fingerprint, client
    return None, None

def name_key(username):
    """Names that look the same to a reader (case, spacing, width) compare equal."""
    return ' '.join(unicodedata.normalize('NFKC', username).casefold().split())

async def handle_hello(websocket, data):
    username = sanitize_input(data['data']['username'])
    user_id = data['data']['user_id']
    try:
        public_key = serialization.load_pem_public_key(data['data']['public_key'].encode('utf-8'))
    except UnsupportedAlgorithm:
        raise ValueError("unsupported public key")
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("not an RSA public key")
    fingerprint = get_fingerprint(public_key)
    if find_client(websocket)[1] is not None or not accept_signed(public_key, fingerprint, data):
        print("Ignored hello: already registered, bad signature or reused counter")
        return
    taken = any(fp != fingerprint and name_key(client['username']) == name_key(username)
                for fp, client in connected_clients.items())
    if taken or not name_key(username):
        # Messages are labelled with the username, so two users must not share one.
        await websocket.send(json.dumps({
            'type': 'chat_message',
            'message': "[Server] That username is empty or already in use. Reconnect with another one."
        }))
        await websocket.close()
        return
    connected_clients[fingerprint] = {
        'websocket': websocket,
        'username': username,
        'user_id': user_id,
        'public_key': public_key
    }
    await broadcast_user_list()

async def dispatch(websocket, data):
    if data.get('type') != 'signed_data':
        return
    if data['data']['type'] == 'hello':
        await handle_hello(websocket, data)
        return

    # Everything after hello must be signed by the key this connection registered.
    fingerprint, client = find_client(websocket)
    if client is None or not accept_signed(client['public_key'], fingerprint, data):
        print("Ignored message: not registered, bad signature or reused counter")
        return
    # The sender shown to others is the registered user, not the name in the message:
    # a valid signature proves which key signed, not that the claimed name is theirs.
    sender = client['username']
    if data['data']['type'] == 'public_chat':
        await broadcast_message(data['data']['message'], sender)
    elif data['data']['type'] == 'private_chat':
        recipient = sanitize_input(data['data']['recipient'])
        message = sanitize_input(data['data']['message'])
        await send_private_message(recipient, message, sender)
    elif data['data']['type'] == 'file_transfer':
        recipient = sanitize_input(data['data']['recipient'])
        file_url = data['data']['file_url']
        # The recipient's client fetches this URL, so only relay links to our own uploads.
        if not file_url.startswith(FILES_URL) or stored_path(file_url[len(FILES_URL):]) is None:
            print("Ignored file transfer: not a file uploaded to this server")
            return
        file_name = data['data']['file_name']
        await send_file_transfer(recipient, file_url, sender, file_name)
        print(f"File transfer from {sender} to {recipient} initiated")  # Generic log message
    elif data['data']['type'] == 'list_members':
        await send_user_list(websocket)

def remove_client(websocket):
    """Forget every entry for this connection. Returns True if one was removed."""
    stale = [fp for fp, client in connected_clients.items() if client['websocket'] is websocket]
    for fp in stale:
        del connected_clients[fp]
    return bool(stale)

async def send_to_all(payload):
    """Send to every listed client and drop the ones whose connection is closed.

    A closed connection must not raise out of here: the exception used to reach the
    handler of the client who triggered the broadcast, which then removed that
    (still connected) client instead of the closed one.
    """
    text = json.dumps(payload)
    closed = []
    for client in list(connected_clients.values()):
        try:
            await client['websocket'].send(text)
        except websockets.ConnectionClosed:
            closed.append(client['websocket'])
    for websocket in closed:
        remove_client(websocket)
    return bool(closed)

async def send_to(websocket, payload):
    """Send to one client; if its connection is closed, drop it, not the sender."""
    try:
        await websocket.send(json.dumps(payload))
    except websockets.ConnectionClosed:
        if remove_client(websocket):
            await broadcast_user_list()

async def broadcast_message(message, sender):
    if await send_to_all({
        'type': 'chat_message',
        'message': f"[Public] {sender}: {message}"
    }):
        await broadcast_user_list()

async def send_private_message(recipient, message, sender):
    recipient_fingerprint = None
    for fp, client in connected_clients.items():
        if client['username'] == recipient:
            recipient_fingerprint = fp
            break

    if recipient_fingerprint and recipient_fingerprint in connected_clients:
        await send_to(connected_clients[recipient_fingerprint]['websocket'], {
            'type': 'chat_message',
            'message': f"[Private] {sender}: {message}"
        })
        print(f"{sender} sent a private message to {recipient}")  # Generic log message
    else:
        print(f"Recipient {recipient} not found")  # Debugging statement

async def send_file_transfer(recipient, file_url, sender, file_name):
    recipient_fingerprint = None
    for fp, client in connected_clients.items():
        if client['username'] == recipient:
            recipient_fingerprint = fp
            break

    if recipient_fingerprint and recipient_fingerprint in connected_clients:
        await send_to(connected_clients[recipient_fingerprint]['websocket'], {
            'type': 'file_transfer',
            'file_url': file_url,
            'sender': sender,
            'file_name': file_name
        })
    else:
        print(f"Recipient {recipient} not found")  # Debugging statement

async def send_user_list(websocket):
    users = [{"username": client['username'], "user_id": client['user_id']} for client in connected_clients.values()]
    await websocket.send(json.dumps({
        'type': 'user_list',
        'users': users
    }))

async def broadcast_user_list():
    # Each pass sends the list without the clients the previous pass found closed.
    while True:
        users = [{"username": client['username'], "user_id": client['user_id']} for client in connected_clients.values()]
        if not await send_to_all({'type': 'user_list', 'users': users}):
            return

def get_fingerprint(public_key):
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_bytes)
    return base64.b64encode(digest.finalize()).decode('utf-8')

async def serve(ssl_context):
    loop = asyncio.get_running_loop()
    stop = loop.create_future()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set_result, None)
        except (NotImplementedError, RuntimeError):
            pass  # Windows: Ctrl+C still raises KeyboardInterrupt.
    async with websockets.serve(handle_client, WEBSOCKET_HOST, WEBSOCKET_PORT, ssl=ssl_context):
        print(f"WebSocket server listening on wss://{WEBSOCKET_HOST}:{WEBSOCKET_PORT}")
        await stop

def key_password():
    """The password that encrypts server.key on disk.

    It used to be a fixed string written in this file, so the
    encryption protected nothing. Set SERVER_KEY_PASSWORD to keep a certificate
    across runs; otherwise each run uses a random password, which is enough
    because the certificate is created at start and removed at exit.
    """
    return os.environ.get("SERVER_KEY_PASSWORD") or secrets.token_urlsafe(32)

def prepare_ssl_context(password):
    generate_ssl_certificates(password)
    try:
        return load_ssl_context(password)
    except InvalidTag:
        # A certificate left by a run that used another password (for example one
        # that was killed before cleanup) cannot be decrypted: make a new one.
        print("Existing server.key was encrypted with another password; regenerating it.")
        cleanup()
        generate_ssl_certificates(password)
        return load_ssl_context(password)

def main():
    ssl_context = prepare_ssl_context(key_password())

    # Run Flask in a daemon thread so it ends with the WebSocket server.
    flask_thread = threading.Thread(target=run_flask, daemon=True)
    flask_thread.start()

    try:
        asyncio.run(serve(ssl_context))
    except KeyboardInterrupt:
        pass
    finally:
        cleanup()

if __name__ == "__main__":
    main()
