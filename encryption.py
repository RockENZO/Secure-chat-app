from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64
import os

# Group 11
## Ge Wang | a1880714
## Yong Yue Beh | a1843874
## Liew Yi Hui | a1907230
## Mustafa Jamale | a1863981

def generate_rsa_keypair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key

def encrypt_message(message, recipient_public_key):
    """Encrypt ``message`` for one recipient as in the README's chat format.

    Returns base64 ``(chat, iv, symm_key)``. ``chat`` is the AES-GCM ciphertext
    followed by its 16-byte authentication tag. The tag used to be dropped, so
    ``decrypt_message`` could never verify (and always failed on) a message.
    """
    aes_key = os.urandom(32)
    iv = os.urandom(16)  # IV length fixed by the protocol section of the README
    encrypted_message = AESGCM(aes_key).encrypt(iv, message.encode(), None)

    encrypted_aes_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return base64.b64encode(encrypted_message).decode('utf-8'), base64.b64encode(iv).decode('utf-8'), base64.b64encode(encrypted_aes_key).decode('utf-8')

def decrypt_message(data, private_key):
    """Decrypt a chat produced by ``encrypt_message`` (first entry of ``symm_keys``)."""
    iv = base64.b64decode(data['data']['iv'])
    encrypted_aes_key = base64.b64decode(data['data']['symm_keys'][0])
    encrypted_message = base64.b64decode(data['data']['chat'])

    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Raises cryptography.exceptions.InvalidTag if the ciphertext, IV or tag
    # was altered, or the key does not match.
    return AESGCM(aes_key).decrypt(iv, encrypted_message, None).decode()
