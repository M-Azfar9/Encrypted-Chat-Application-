# secure_client.py
import socket
from secure_crypto import derive_key_from_password, encrypt_aes_cbc

SERVER_IP = "51.20.8.236"   # change to EC2 public IP for cloud demo
SERVER_PORT = 65432

# Must match server
PASSPHRASE = "my_super_secret_passphrase_lab"  # same as server

def main():
    key = derive_key_from_password(PASSPHRASE)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_IP, SERVER_PORT))
        print(f"Connected to {SERVER_IP}:{SERVER_PORT}")
        while True:
            msg = input("Type message (or 'exit'): ")
            if msg.lower() == "exit":
                break
            b64payload = encrypt_aes_cbc(msg, key)
            # send newline-terminated
            s.sendall((b64payload + "\n").encode("utf-8"))
            # optional read ack
            ack = s.recv(1024)
            print("Server:", ack.strip().decode("utf-8"))
    print("Connection closed.")

if __name__ == "__main__":
    main()
