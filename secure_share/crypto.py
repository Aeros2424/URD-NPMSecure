# crypto.py
# All the crypto the system uses is in this one file, since it is easier to explain when its all in one place
# The server and client just call these functions, they dont do any crypto on their own
# Each part is from one of the lectures: signatures, diffie-hellman, aes-gcm and hmac

import base64
import hashlib
import hmac
import os
import secrets

from Crypto.Cipher import AES
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


# Turning bytes into text and back
# Keys and encrypted data are bytes, but the messages get sent as JSON, which is just text
# So basically these two turn bytes into text, and text back into bytes

def to_text(data):
    return base64.b64encode(data).decode("ascii")


def to_bytes(text):
    return base64.b64decode(text)


# RSA signatures (lecture 7)
# First, the server and client (owner or team member) generate RSA keys (public and private)
# I only use RSA for signatures here, it never encrypts anything
# Private key creates the signature, public key checks it

# Generates the RSA keys. It only gives back the private key since the public key comes out of it
def rsa_generate():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


# Creates a signature over a message with the private key
# Signature = Sign(Message, PrivateKey), same as the lecture slide
def rsa_sign(private_key, message):
    signature = private_key.sign(
        message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return to_text(signature)


# Verifies the signature with the public key, gives back True or False
# If the message got changed, or a different private key signed it, it is False
# This is how the receiver knows it really came from whoever owns that private key
def rsa_verify(public_key, message, signature):
    try:
        public_key.verify(
            to_bytes(signature),
            message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, ValueError):
        return False


# These four just turn a key into text and back, since a key needs to be text to be saved in a file or sent over
def public_key_to_text(public_key):
    pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem.decode("ascii")


def public_key_from_text(text):
    return serialization.load_pem_public_key(text.encode("ascii"))


def private_key_to_text(private_key):
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return pem.decode("ascii")


def private_key_from_text(text):
    return serialization.load_pem_private_key(text.encode("ascii"), password=None)


# The fingerprint is just a SHA-256 hash of the public key (lecture 6), cut short
# I cut it short so two people can compare it by eye and know they have the same key
def fingerprint(public_key):
    return hashlib.sha256(public_key_to_text(public_key).encode("ascii")).hexdigest()[:16]


# Diffie-hellman exchange (lecture 5)
# p and g are public numbers that everyone uses (this p is the really big one from RFC 3526, since a small p is easy to break)
# Each side has a private key (a secret number) and a public key (computed from it)
# Both sides send their public keys to each other and compute the shared key

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
G = 2


# The private key is a random secret number, and it is never sent to anyone
def dh_private_key():
    return secrets.randbelow(P - 3) + 2


# The public key is computed from the private key (g^private mod p), and this is the one that gets sent over
# It is fine to send since you cant work back from it to the private key
def dh_public_key(private_key):
    return pow(G, private_key, P)


# Computes the shared key from the other side's public key and my own private key
# Both sides end up with the same value, and the value itself is never sent
# Then I hash it with SHA-256 (lecture 6) since aes needs a 32 byte key, and the shared number is way bigger than that
# Also refuse public keys like 0 or 1, since then the shared key would be easy to guess
def dh_shared_key(their_public_key, my_private_key):
    if not 2 <= their_public_key <= P - 2:
        raise ValueError("Diffie-Hellman public key is out of range")
    shared_number = pow(their_public_key, my_private_key, P)
    return hashlib.sha256(shared_number.to_bytes(256, "big")).digest()


# Encrypting with aes-gcm (lecture 4)
# This encrypts the messages and the confidential columns, so nobody can read the data without the key
# I used gcm since it also catches tampering (thats what the tag is for)

# Makes a new random key (32 bytes). The two team keys are made with this
def new_key():
    return os.urandom(32)


# Encrypts with aes-gcm. A new nonce is made every time, since using the same nonce twice with the same key is not safe
# (it also means the same data never comes out the same twice)
# nonce + ciphertext + tag get put together so it can be sent as one piece of text
def aes_encrypt(key, plaintext):
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return to_text(nonce + ciphertext + tag)


# Decrypts with aes-gcm. Splits the text back into nonce, ciphertext and tag first
# If the key is wrong or the data got changed, it fails with an error (ValueError) instead of giving back wrong data
def aes_decrypt(key, text):
    raw = to_bytes(text)
    nonce, ciphertext, tag = raw[:12], raw[12:-16], raw[-16:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


# Making pseudonyms with hmac (lecture 7 and 8)
# Turns a name into a pseudonym with the team hmac key
# Same name + same key always gives the same pseudonym, so it still works for data analysis (you can still group by package)
# It cant be reversed since hmac is not encryption
# I used hmac instead of a plain hash since without the key, the server cant just hash package names and compare
def pseudonym(key, name):
    return hmac.new(key, name.encode("utf-8"), hashlib.sha256).hexdigest()
