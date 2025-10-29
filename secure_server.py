# secure_server.py
import socket
import threading
from datetime import datetime
from secure_crypto import derive_key_from_password, decrypt_aes_cbc

HOST = "0.0.0.0"
PORT = 65432

# Pre-shared passphrase (must match client)
PASSPHRASE = "my_super_secret_passphrase_lab"  # for demo; don't hardcode in prod

def handle_client(conn, addr, key):
    print(f"[{datetime.now()}] Connected by {addr}")
    # use makefile to read newline-terminated messages
    f = conn.makefile(mode="rwb")
    try:
        while True:
            line = f.readline()
            if not line:
                break
            b64msg = line.strip().decode("utf-8")
            try:
                plaintext = decrypt_aes_cbc(b64msg, key)
                print(f"[{datetime.now()}] From {addr}: {plaintext}")
                # optional ack
                conn.sendall(b"ACK\n")
            except Exception as e:
                print(f"[{datetime.now()}] Failed to decrypt from {addr}: {e}")
                conn.sendall(b"ERR\n")
    except Exception as e:
        print(f"[{datetime.now()}] Error with connection {addr}: {e}")
    finally:
        f.close()
        conn.close()
        print(f"[{datetime.now()}] Connection closed: {addr}")

def main():
    key = derive_key_from_password(PASSPHRASE)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen()
        print(f"Server listening on {HOST}:{PORT}")
        while True:
            conn, addr = s.accept()
            thread = threading.Thread(target=handle_client, args=(conn, addr, key), daemon=True)
            thread.start()

if __name__ == "__main__":
    main()
