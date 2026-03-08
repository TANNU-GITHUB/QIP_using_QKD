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


# ================= BB84 RECEIVE =================
def bb84_receive(conn, n=200):
    bases = ['+', 'x']

    print("Receiving BB84 transmission...")

    alice_bases = recv_msg(conn).split(',')
    alice_bits = recv_msg(conn).split(',')

    eve_probability = 0.2
    channel_bits = []

    for i in range(n):
        bit = int(alice_bits[i])

        if random.random() < eve_probability:
            eve_basis = random.choice(['+', 'x'])
            if eve_basis != alice_bases[i] and random.random() < 0.5:
                bit = 1 - bit

        channel_bits.append(str(bit))

    bob_bases = [random.choice(bases) for _ in range(n)]
    send_msg(conn, ','.join(bob_bases))

    matching = list(map(int, recv_msg(conn).split(',')))

    bob_key = []
    for i in matching:
        bob_key.append(channel_bits[i])

    # ---- Eve Detection ----
    sample_size = max(20, len(bob_key) // 3)
    sample_indices = random.sample(range(len(bob_key)), sample_size)

    send_msg(conn, ','.join(map(str, sample_indices)))
    alice_sample = recv_msg(conn).split(',')

    errors = sum(1 for i in range(sample_size)
                 if bob_key[sample_indices[i]] != alice_sample[i])

    error_rate = errors / sample_size
    print("Error rate:", error_rate)

    if error_rate > 0.15:
        send_msg(conn, "ABORT")
        raise Exception("⚠️ Eve detected!")

    send_msg(conn, "OK")

    # 🔥 RECONCILIATION STEP (force identical key)
    final_key = ''.join(bob_key[i] for i in range(len(bob_key))
                        if i not in sample_indices)

    send_msg(conn, final_key)

    print("Bob key hash:", hashlib.sha256(final_key.encode()).hexdigest()[:16])
    print("Final key length:", len(final_key))

    return final_key


def derive_aes_key(key):
    return hashlib.sha256(key.encode()).digest()


# ================= RECEIVE FILE =================
def receive_excel(conn, aes_key):
    print("Receiving encrypted Excel file...")

    iv = conn.recv(16)
    size = int(conn.recv(16).decode().strip())

    data = b''
    while len(data) < size:
        data += conn.recv(4096)

    cipher = AES.new(aes_key, AES.MODE_CFB, iv=iv)
    decrypted = cipher.decrypt(data)

    with open("decrypted_from_alice.xlsx", "wb") as f:
        f.write(decrypted)

    print("Excel file saved successfully.")


# ================= SERVER =================
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind((HOST, PORT))
    s.listen()
    print("Bob waiting for Alice...")

    conn, addr = s.accept()
    with conn:
        print("Connected:", addr)

        key = bb84_receive(conn)
        aes_key = derive_aes_key(key)
        receive_excel(conn, aes_key)

        print("Bob finished")