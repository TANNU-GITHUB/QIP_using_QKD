import socket
import hashlib
import struct
from Crypto.Cipher import AES
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from Crypto.Hash import SHA256
from kyber_py.kyber import Kyber512

k512 = Kyber512

def recv_all(sock, n):
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet: return None
        data += packet
    return data

def send_encrypted_file(sock, key, filename):
    with open(filename, "rb") as f:
        file_data = f.read()
    cipher = AES.new(key, AES.MODE_GCM)
    nonce = cipher.nonce
    enc_data, tag = cipher.encrypt_and_digest(file_data)
    
    sock.sendall(struct.pack("!I", len(nonce)) + nonce)
    sock.sendall(struct.pack("!I", len(tag)) + tag)
    sock.sendall(struct.pack("!I", len(enc_data)) + enc_data)
    print(f"✅ {filename} encrypted and sent.")

HOST, PORT = "127.0.0.1", 5000
alice_key = ECC.generate(curve='P-256')
alice_pub = alice_key.public_key().export_key(format='DER')

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((HOST, PORT))

pk, sk = k512.keygen()
h = SHA256.new(pk)
signature_A = DSS.new(alice_key, 'fips-186-3').sign(h)

s.sendall(struct.pack("!I", len(alice_pub)) + alice_pub)
s.sendall(struct.pack("!I", len(pk)) + pk)
s.sendall(struct.pack("!I", len(signature_A)) + signature_A)

bob_pub_size = struct.unpack("!I", recv_all(s, 4))[0]
bob_pub = ECC.import_key(recv_all(s, bob_pub_size))
ct_size = struct.unpack("!I", recv_all(s, 4))[0]
ciphertext = recv_all(s, ct_size)
sig_b_size = struct.unpack("!I", recv_all(s, 4))[0]
signature_B = recv_all(s, sig_b_size)


try:
    DSS.new(bob_pub, 'fips-186-3').verify(SHA256.new(ciphertext), signature_B)
    print("✅ Bob authenticated")
    shared_secret = k512.decaps(sk, ciphertext)
    aes_key = hashlib.sha256(shared_secret).digest()
    print(f"🔑 Derived AES Key (Hex): {aes_key.hex()}")

    send_encrypted_file(s, aes_key, "Before_NEQR_State.csv")
    send_encrypted_file(s, aes_key, "After_NEQR_State.csv")

except ValueError:
    print("❌ Authentication failed!")

s.close()