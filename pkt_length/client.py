import scapy
import os, sys
import socket
import requests


# 10 MB
data_size_1 = 10 * 1024 * 1024
data_1 = os.urandom(data_size_1)
# 5 MB
# data_size_2 = 5 * 1024 * 1024
# data_2 = os.urandom(data_size_2)

def get_public_ip():
    return requests.get("https://api.ipify.org").text

def get_min_pkts(data_len, mss):
    min_num_of_pkts = int(data_len / mss)
    pkt_len = round(data_len / min_num_of_pkts)
    return pkt_len

def iter_chunks(buf: bytes, chunk_size: int):
    mv = memoryview(buf)                 # zero‑copy wrapper
    for pos in range(0, len(mv), chunk_size):
        yield mv[pos : pos + chunk_size]


def client(host: str, port: int):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            # sock.bind((host, port))

            sock.connect((host, port))

            # Advertised MSS (lower of the two)
            MSS = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)  # Can use Scapy to sniff MSS header in SYN/SYN-ACK packets instead

            pkt_len = get_min_pkts(sys.getsizeof(data_1), MSS)

            # Chunk the data into specified sizes
            for chunk in iter_chunks(data_1, pkt_len):
                sock.sendall(chunk)

            full_resp = bytearray()
            while True:
                chunk = sock.recv(4096)
                if not chunk:  # no more data, server closed
                    break
                full_resp.extend(chunk)

            print(len(full_resp))  # Should be 5 MB

        except socket.error as e:
            print(f"Socket error: {e}")



if __name__ == "__main__":
    ip_host = get_public_ip()
    print(f"IP address: {ip_host}")
    SERVER_HOST = ip_host
    SERVER_PORT = 9050

    client(SERVER_HOST, SERVER_PORT)