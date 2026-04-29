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

def receive_and_decrypt(sock, key, output_name):
    try:
        nonce_size = struct.unpack("!I", recv_all(sock, 4))[0]
        nonce = recv_all(sock, nonce_size)
        tag_size = struct.unpack("!I", recv_all(sock, 4))[0]
        tag = recv_all(sock, tag_size)
        data_size = struct.unpack("!I", recv_all(sock, 4))[0]
        enc_data = recv_all(sock, data_size)

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        data = cipher.decrypt_and_verify(enc_data, tag)
        with open(output_name, "wb") as f:
            f.write(data)
        print(f"✅ Received and saved as: {output_name}")
    except Exception as e:
        print(f"❌ Error receiving file: {e}")

HOST, PORT = "127.0.0.1", 5000
bob_key = ECC.generate(curve='P-256')
bob_pub = bob_key.public_key().export_key(format='DER')

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind((HOST, PORT))
s.listen(1)
conn, addr = s.accept()

a_pub_size = struct.unpack("!I", recv_all(conn, 4))[0]
alice_pub = ECC.import_key(recv_all(conn, a_pub_size))
pk_size = struct.unpack("!I", recv_all(conn, 4))[0]
pk = recv_all(conn, pk_size)
sig_a_size = struct.unpack("!I", recv_all(conn, 4))[0]
signature_A = recv_all(conn, sig_a_size)

try:
    DSS.new(alice_pub, 'fips-186-3').verify(SHA256.new(pk), signature_A)
    print("✅ Alice authenticated")
    ciphertext, shared_secret = k512.encaps(pk)
    
    if len(ciphertext) == 32: ciphertext, shared_secret = shared_secret, ciphertext
    
    signature_B = DSS.new(bob_key, 'fips-186-3').sign(SHA256.new(ciphertext))
    
    conn.sendall(struct.pack("!I", len(bob_pub)) + bob_pub)
    conn.sendall(struct.pack("!I", len(ciphertext)) + ciphertext)
    conn.sendall(struct.pack("!I", len(signature_B)) + signature_B)

    aes_key = hashlib.sha256(shared_secret).digest()
    print(f"🔑 Derived AES Key (Hex): {aes_key.hex()}")

    receive_and_decrypt(conn, aes_key, "decrypted_before.csv")
    receive_and_decrypt(conn, aes_key, "decrypted_after.csv")

except ValueError:
    print("❌ Authentication failed!")

conn.close()
s.close()