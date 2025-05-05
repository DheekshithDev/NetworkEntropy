import socket
# import requests
import sys, os


# 5 MB
data_size_2 = 5 * 1024 * 1024
data_2 = os.urandom(data_size_2)

def get_min_pkts(data_len, mss):
    min_num_of_pkts = int(data_len / mss)
    pkt_len = round(data_len / min_num_of_pkts)
    return pkt_len

def iter_chunks(buf: bytes, chunk_size: int):
    mv = memoryview(buf)                 # zero‑copy wrapper
    for pos in range(0, len(mv), chunk_size):
        yield mv[pos : pos + chunk_size]


def run_server(host: str, port: int):
    # Create, bind, and listen
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        actual_ip, actual_port = srv.getsockname()
        srv.listen()
        print(f"Server listening on {actual_ip}:{actual_port}")
        try:
            while True:
                conn, addr = srv.accept()
                print(f"Connection from {addr}")
                with conn:
                    # Receive the full payload
                    received = bytearray()
                    while True:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        received.extend(chunk)
                    print(f"  → Received {len(received)} bytes")

                    # Advertised MSS (lower of the two)
                    MSS = conn.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)  # Can use Scapy to sniff MSS header in SYN/SYN-ACK packets instead

                    pkt_len = get_min_pkts(sys.getsizeof(data_2), MSS)

                    # Chunk the data into specified sizes and send the response
                    for chunk in iter_chunks(data_2, pkt_len):
                        conn.sendall(chunk)

        except socket.error as e:
            print(f"Socket error: {e}")


if __name__ == "__main__":
    HOST = '0.0.0.0'
    PORT = 9050

    run_server(HOST, PORT)
