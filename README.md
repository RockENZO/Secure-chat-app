# OLAF/Neighbourhood protocol modified

## Group 11
- Ge Wang | a1880714
- Yong Yue Beh | a1843874
- Liew Yi Hui | a1907230
- Mustafa Jamale | a1863981

## Setting up virtual environment
```bash
python -m venv .venv
```
To activate the venv, use the command:
```bash
source .venv/bin/activate
```

## Dependencies
Python 3.11 or newer. `requirements.txt` pins the direct dependencies the tests run with:
websockets, cryptography, Flask, flask-cors, Werkzeug, requests, and bcrypt and PyJWT for `auth.py`.
`server.py` also needs the `openssl` command to create its self-signed certificate.

## Installation

First, install the required dependencies using the following command:

```bash
pip install -r requirements.txt
```

For the tkinter GUI in `client.py`, Python needs Tk support:
  - For mac:
```bash
brew install tcl-tk
```

  - For win/linux:
```bash
sudo apt-get install python3-tk
```


## Running the Application
To start the WebSocket server, run:
```bash
python server.py
```

To run the client and connect to the WebSocket server, use:
```bash
python client.py
```

Press Ctrl+C to stop the server. It removes the certificate it created.

The server encrypts its private key on disk with `SERVER_KEY_PASSWORD` when that variable is set, and with a random
password for each run otherwise.

Shared files go to an `uploads` folder in the directory the server was started from. Each is stored under a random
name and removed after one download or when the recipient declines. The link works for anyone who has it until then.

## Tests
```bash
python -m unittest discover -s tests -v
```
The tests cover file upload, one-time download and deletion, and serve the WebSocket handler from `server.py` on a free local port, without TLS, and check
how it handles disconnects, malformed frames, forged or replayed messages and duplicate usernames. They do not
start the GUI client, but one test sends the messages `client.py` signs.
`tests/test_encryption.py` checks the chat encryption helpers in `encryption.py`: round trip, wire format, and
rejection of a tampered ciphertext or IV.

## Definitions
- **User** A user has a key pair. Each user connects to one server at a time.
- **Server** A server receives messages from clients and relays them towards the destination.
- **Neighbourhood** Servers organise themselves in a meshed network called a neighborhood. Each server in a neighbourhood is aware of and connects to all other servers
- **Fingerprint** A fingerprint is the unique identification of a user. It is obtained by taking SHA-256(exported RSA public key)

## Main design principles
This protocol specification was obtained by taking parts of the original OLAF protocol combined with the neighbourhood protocol. The network structure resembles the original neighbourhood, while the messages and roles of the servers are similar to OLAF.

## Network Topology
Client-to-client messages travel in the following path:
```
Client (Sender)
  |
  |  Message sent directly
  V  
Server (Owner of the sender)
  |
  |  Message routed to the correct server
  V  
Server (Owner of the receiver)
  |
  |  Message flooded to all receiving clients
  V  
Client (Receiver)
```

If a server "owns" a client, that just means that the client is connected to that server. (Since clients only connect to one server at a time)

The transport layer of this protocol uses Websockets (RFC 6455)

## Protocol defined messages
All messages are sent as UTF-8 JSON objects. 

### Sent by client
Messages include a counter and are signed to prevent replay attacks.

All below messages with `data` follow the below structure:
```JSON
{
    "type": "signed_data",
    "data": {  },
    "counter": 12345,
    "signature": "<Base64 signature of data + counter>"
}
```
`counter` is a monotonically increasing integer. All handlers of a message should track the last counter value sent by a client and reject it if the current value is not greater than the last value. This defeats replay attacks.
The hash used for `signature` follows the SHA-256 algorithm.

`server.py` checks the signature (RSA-PSS with SHA-256 and a 32-byte salt) and the counter on every message and drops
messages that fail. Counters are remembered per public key until the server stops. Chat messages are labelled with the
username registered in `hello`, not with the `sender` in the message, and a `hello` whose username is already in use is
refused. Usernames are first come, first served: there are no accounts, so a name is free again once its user leaves.
The receiving client gets the relayed text without the signature, so it still relies on the server for who sent it.

#### Hello
This message is sent when first connecting to a server to establish your public key.
```JSON
{
    "data": {
        "type": "hello",
        "public_key": "<Exported RSA public key>"
    }
}
```

### Chat
Sent when a user wants to send a chat message to another user[s]. In the protocol, chat messages are end-to-end encrypted.

> **Implementation status:** neither client sends this `chat` message yet. The private chat in `client.py` sends a signed
> `private_chat` message whose text is plaintext inside the TLS connection, so the server can read it. `encryption.py`
> implements the encryption below (`encrypt_message` / `decrypt_message`, tested in `tests/test_encryption.py`) but is
> not called by either client.

```JSON
{
    "data": {
        "type": "chat",
        "destination_servers": [
            "<Address of each recipient's destination server>",
        ],
        "iv": "<Base64 encoded AES initialisation vector>",
        "symm_keys": [
            "<Base64 encoded AES key, encrypted with each recipient's public RSA key>",
        ],
        "chat": "<Base64 encoded AES-GCM ciphertext followed by its 16-byte authentication tag>"
    }
}

{
    "chat": {
        "participants": [
            "<Base64 encoded list of fingerprints of participants, starting with sender>",
        ],
        "message": "<Plaintext message>"
    }
}
```

Group chats are defined similar to how group emails work. Simply send a message to all recipients with multiple `participants`. The `symm_keys` field is an array which lists the AES key for the message encrypted for each recipient using their respective asymmetric key. Each of the `destination_servers`, `symm_keys`, and `participants` are in the same order, except for the sender, which is only included in the `participants` list.

### Public chat
Public chats are not encrypted at all and are broadcasted as plaintext.

```JSON
{
    "data": {
        "type": "public_chat",
        "sender": "<Base64 encoded fingerprint of sender>",
        "message": "<Plaintext message>"
    }
}
```

### Client list
To retrieve a list of all currently connected clients on all servers. Your server will send a JSON response. This does not follow the `data` structure.

```JSON
{
    "type": "client_list_request",
}
```
Server response:
```JSON
{
    "type": "client_list",
    "servers": [
        {
            "address": "<Address of server>",
            "clients": [
                "<Exported RSA public key of client>",
            ]
        },
    ]
}
```

### Sent by server
#### Client update
A server will know when a client disconnects as the socket connection will drop off. 

When one of the following things happens, a server should send a `client_update` message to all other servers in the neighbourhood so that they can update their internal state.
1. A client sends `hello`
2. A client disconnects

You don't need to send an update for clients who disconnected before sending `hello`.

The `client_update` advertises all currently connected users on a particular server.
```JSON
{
    "type": "client_update",
    "clients": [
        "<Exported RSA public key of client>",
    ]
}
```

#### Client update request
When a server comes online, it will have no initial knowledge of clients connected elsewhere, so it needs to request a `client_update` from all other servers in the neighbourhood.

```JSON
{
    "type": "client_update_request"
}
```
All other servers respond by sending `client_update`

## File transfers
File transfers are performed over an HTTP[S] API.

### Upload file
Uplaod a file in the same format as an HTTP form.
```
"<server>/api/upload" {
    METHOD: POST
    body: file
}
```
The server makes no guarantees that it will accept your file or retain it for any given length of time. It can also reject the file based on an arbitrary file size limit. An appropriate `413` error can be returned for this case.

A successful file upload will result in the following response:
```
response {
    body: {
        file_url: "<...>"
    }
}
```
`file_url` is a unique URL that points to the uploaded file which can be retrieved later.

### Retrieve file
```
"<file_url>" {
    METHOD: GET
}
```
The server will respond with the file data. File uploads and downloads are not authenticated and secured only by keeping the unique URL secret.


## Client Responsibilities
When receiving a message from the server, the client first needs to validate the signature against the public key of the sender.

### How to send a message?
There are two things to know about your recipient: their server address and public key. use these to fill out a `"chat"` message and your server will forward it to the correct destination.

### How do you know when you receive a message for you?
When receiving a chat message, you should attempt to decrypt the `symm_key` field, then use that to decrypt the `chat` field. If the result follows the format, then the message is directed to you. You can also check for your public key in the `participants` list.


## Server Responsibilities
A server is primarily a relay for messages. It does only a minimal amount of message parsing and state storage.

It is a server's responsibility to not forward garbage, so it should check all messages to ensure they follow a standard message format as above. This includes incoming (from other servers) and outgoing (from clients) messages.

A server is located by an address which opionally includes a port. The default port is the same as http[s]. 80 for non-TLS and 443 for TLS
- 10.0.0.27:8001
- my.awesomeserver.net
- localhost:666

### Stored state
- Client list. A server should listen to every `client_update` message and use this to keep an internal list of all connected clients in the neighbourhood.
- Files
- List of other servers in the neighbourhood

### Adding a new server to a neighbourhood
The server admins (Whoever is hosting the server) need to agree and each manually add the new server into the stored list.
If not all servers agree on who is in the neighbourhood, the neighbourhood enters an invalid state and it is not guaranteed that all clients will be able to communicate.


## Underlying technologies
The transport layer uses Websockets, meaning the server will need to be HTTP-capable. There are various websocket libraries for the popular programming languages that will handle this.

## Encryption
### Asymmetric Encryption
Asymmetric encryption and decryption is performed with RSA.
- Key size/Modulus length (n) = 2048 bits
- Public exponent (e) = 65537
- Padding scheme: OAEP with SHA-256 digest/hash function
- Public keys are exported in PEM encoding with PKCS8 format.

Signing and verification also uses RSA. It shares the same keys as encryption/decryption.
- Padding scheme: PSS with SHA-256 digest/hash function
- Salt length: 32 bytes

Symmetric encryption is performed with AES in GCM mode.
- Initialisation vector (IV) = 16 bytes (Must be randomly generated)
- Additional/associated data = not used (empty).
- Key length: 32 bytes (256 bits)
- Authentication tag: 16 bytes, appended to the ciphertext
