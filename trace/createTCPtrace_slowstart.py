# gera_http_tcp_slowstart_only.py
# PCAP sintético: 3WH, HTTP GET, transferência em slow start (sem perdas),
# dobrando a quantidade de segmentos por "RTT" (1, 2, 4, 8, ...), e encerramento FIN/ACK.

import struct
import time
import os
from typing import List, Tuple

OUT_DIR = "trace/data"
PCAP_FILE = os.path.join(OUT_DIR, "http_tcp_slowstart_to_avoidance.pcap")

# ==========================
# Utilidades de Checksum
# ==========================
def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack("!%dH" % (len(data)//2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

def tcp_checksum(src_ip: bytes, dst_ip: bytes, tcp_hdr: bytes, payload: bytes=b"") -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    data = pseudo + tcp_hdr + payload
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data)//2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

# ==========================
# Builders de headers
# ==========================
def eth_header(src_mac: bytes, dst_mac: bytes, eth_type: int=0x0800) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", eth_type)

def ip2int(ip: str) -> int:
    a,b,c,d = [int(x) for x in ip.split(".")]
    return struct.unpack("!I", struct.pack("!BBBB", a,b,c,d))[0]

def ip_header(src_ip: str, dst_ip: str, total_len: int, ttl: int=64, proto: int=6, identification: int=0x1234) -> bytes:
    version_ihl = (4 << 4) | 5
    dscp_ecn = 0
    flags_frag = 0x4000  # DF
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        dscp_ecn,
        total_len,
        identification,
        flags_frag,
        ttl,
        proto,
        0,  # checksum placeholder
        struct.pack("!I", ip2int(src_ip)),
        struct.pack("!I", ip2int(dst_ip)),
    )
    csum = ip_checksum(header)
    header = header[:10] + struct.pack("!H", csum) + header[12:]
    return header

def tcp_header(src_port: int, dst_port: int, seq: int, ack: int, flags: int,
               win: int, payload_len: int, src_ip: str, dst_ip: str, options: bytes=b"") -> bytes:
    data_offset = (5 + len(options)//4) << 4  # em words de 32 bits
    urg_ptr = 0
    hdr_wo_sum = struct.pack("!HHIIHHHH",
        src_port, dst_port, seq, ack,
        (data_offset << 8) | flags,
        win, 0, urg_ptr
    ) + options
    csum = tcp_checksum(struct.pack("!I", ip2int(src_ip)),
                        struct.pack("!I", ip2int(dst_ip)),
                        hdr_wo_sum, b"\x00"*payload_len)
    hdr = struct.pack("!HHIIHHHH",
        src_port, dst_port, seq, ack,
        (data_offset << 8) | flags,
        win, csum, urg_ptr
    ) + options
    return hdr

# ==========================
# PCAP writer
# ==========================
def write_pcap(packets: List[Tuple[float, bytes]], path: str):
    gh = struct.pack("<IHHIIII",
        0xa1b2c3d4,  # magic
        2, 4,        # version
        0,           # thiszone
        0,           # sigfigs
        65535,       # snaplen
        1            # LINKTYPE_ETHERNET
    )
    with open(path, "wb") as f:
        f.write(gh)
        for ts, frame in packets:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            f.write(frame)

# ==========================
# Cenário e construção
# ==========================
# Endereços
CLIENT_MAC = bytes.fromhex("001122334455")
SERVER_MAC = bytes.fromhex("aabbccddeeff")
CLIENT_IP = "10.0.0.2"
SERVER_IP = "10.0.0.1"
CLIENT_PORT = 50000
SERVER_PORT = 80

# Flags TCP
FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10

# Parâmetros de “rede”
MSS = 1460
WIN = 64240

# Controle do experimento (slow start)
INITIAL_BURST = 1     # começa com 1 segmento
NUM_RTT_PHASES = 6    # número de "RTTs" (1,2,4,8,16,32) → ajuste à vontade
BURST_SPACING = 0.01  # espaçamento entre segmentos de uma mesma rajada
RTT_GAP = 0.04        # espaçamento entre fim da rajada do servidor e o ACK do cliente

def build_packet(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b"", ip_id=0x1234, ttl=64) -> bytes:
    eth = eth_header(src_mac, dst_mac)
    tcp = tcp_header(src_port, dst_port, seq, ack, flags, WIN, len(payload), src_ip, dst_ip)
    ip_total = 20 + len(tcp) + len(payload)
    iphdr = ip_header(src_ip, dst_ip, ip_total, ttl=ttl, identification=ip_id)
    return eth + iphdr + tcp + payload

def main():
    pkts = []
    base_time = time.time()
    t = 0.0
    dt = 0.02  # separação “básica” entre eventos (handshake, GET, etc.)

    # SEQs iniciais
    cli_seq = 5000
    srv_seq = 1000

    # 1) 3-way handshake
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq, 0, FLAG_SYN)))
    t += dt
    pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_SYN|FLAG_ACK)))
    srv_seq += 1
    t += dt
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_ACK)))
    t += dt

    # 2) HTTP GET (PSH+ACK)
    http_get = b"GET /longfile.bin HTTP/1.1\r\nHost: demo.example\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\n"
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_PSH|FLAG_ACK, http_get)))
    cli_seq += len(http_get)
    t += dt
    # ACK do servidor ao GET
    pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_ACK)))
    t += dt

    # 3) Slow Start puro: numa série de “RTTs”, o servidor envia 1, 2, 4, 8, ...
    burst_size = INITIAL_BURST
    for phase in range(NUM_RTT_PHASES):
        # servidor envia 'burst_size' segmentos
        for i in range(burst_size):
            payload = b"A" * MSS
            pkt = build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_ACK|FLAG_PSH, payload)
            pkts.append((base_time + t, pkt))
            srv_seq += len(payload)
            t += BURST_SPACING  # pacotes da mesma rajada mais “apertados”
        # (gap de RTT) cliente envia ACK cumulativo para tudo recebido
        t += RTT_GAP
        pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_ACK)))
        t += dt
        # dobra a rajada para próxima fase
        burst_size *= 2

    # 4) Encerramento (FIN/ACK dos dois lados)
    pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_FIN|FLAG_ACK)))
    srv_seq += 1
    t += dt
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_ACK)))
    t += dt
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_FIN|FLAG_ACK)))
    cli_seq += 1
    t += dt
    pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, SERVER_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_ACK)))
    t += dt

    write_pcap(pkts, PCAP_FILE)
    print(f"PCAP gerado em: {PCAP_FILE}")

if __name__ == "__main__":
    main()
