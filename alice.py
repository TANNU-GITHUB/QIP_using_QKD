import socket
import random
import hashlib
from Crypto.Cipher import AES

HOST = "127.0.0.1"
PORT = 5000


# ================= SOCKET FUNCTIONS =================
def send_msg(sock, msg):
    data = msg.encode()
    sock.sendall(str(len(data)).encode().ljust(16))
    sock.sendall(data)


def recv_msg(sock):
    size = int(sock.recv(16).decode().strip())
    data = b''
    while len(data) < size:
        packet = sock.recv(4096)
        data += packet
    return data.decode()


# ================= BB84 SEND =================
def bb84_send(sock, n=200):
    bases = ['+', 'x']

    print("Starting BB84 transmission...")

    alice_bits = [random.randint(0, 1) for _ in range(n)]
    alice_bases = [random.choice(bases) for _ in range(n)]

    send_msg(sock, ','.join(alice_bases))
    send_msg(sock, ','.join(map(str, alice_bits)))

    bob_bases = recv_msg(sock).split(',')

    matching = [i for i in range(n) if alice_bases[i] == bob_bases[i]]
    send_msg(sock, ','.join(map(str, matching)))

    key = [str(alice_bits[i]) for i in matching]

    # ---- Eve Detection ----
    sample_indices = list(map(int, recv_msg(sock).split(',')))
    sample_bits = [key[i] for i in sample_indices]
    send_msg(sock, ','.join(sample_bits))

    status = recv_msg(sock)
    if status == "ABORT":
        raise Exception("⚠️ Eve detected.")

    # 🔥 FULL RECONCILIATION (force identical key)
    corrected_key = recv_msg(sock)

    print("Alice key hash:", hashlib.sha256(corrected_key.encode()).hexdigest()[:16])
    print("Final key length:", len(corrected_key))
    return corrected_key


def derive_aes_key(key):
    return hashlib.sha256(key.encode()).digest()


# ================= SEND FILE =================
def send_excel(sock, aes_key, filename):
    print("Encrypting & sending Excel file...")

    with open(filename, "rb") as f:
        data = f.read()

    cipher = AES.new(aes_key, AES.MODE_CFB)
    ciphertext = cipher.encrypt(data)

    # ✅ Print FULL encrypted data in HEX 
    print("\n================ ENCRYPTED DATA (HEX) ================\n") 
    print(ciphertext.hex()) 
    print("\n======================================================\n")

    sock.sendall(cipher.iv)
    sock.sendall(str(len(ciphertext)).encode().ljust(16))
    sock.sendall(ciphertext)

    print("Excel file sent securely.")


# ================= CLIENT =================
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.connect((HOST, PORT))
    print("Connected to Bob")

    key = bb84_send(s)
    aes_key = derive_aes_key(key)
    send_excel(s, aes_key, "data.xlsx")

    print("Alice finished")