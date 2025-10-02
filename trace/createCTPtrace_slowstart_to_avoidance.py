#!/usr/bin/env python3
# gera_http_tcp_slowstart_to_avoidance.py
# Gera um PCAP sintético: handshake, HTTP GET, slow-start (1,2,4,8),
# perda dentro da rajada de 8 -> 3 dup ACKs -> fast retransmit -> congestion avoidance.
# Escreve em trace/data/http_tcp_slowstart_to_avoidance.pcap (diretório criado automaticamente).

import struct
import time
import os
from typing import List, Tuple

OUT_DIR = "trace/data"
PCAP_FILE = os.path.join(OUT_DIR, "http_tcp_slowstart_to_avoidance.pcap")

# -------------------------
# Checksums / utilitários
# -------------------------
def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

def tcp_checksum(src_ip: bytes, dst_ip: bytes, tcp_hdr: bytes, payload: bytes = b"") -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    data = pseudo + tcp_hdr + payload
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

# -------------------------
# Cabeçalhos
# -------------------------
def eth_header(src_mac: bytes, dst_mac: bytes, eth_type: int = 0x0800) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", eth_type)

def ip2int(ip: str) -> int:
    a, b, c, d = [int(x) for x in ip.split(".")]
    return struct.unpack("!I", struct.pack("!BBBB", a, b, c, d))[0]

def ip_header(src_ip: str, dst_ip: str, total_len: int, ttl: int = 64, proto: int = 6, identification: int = 0x1234) -> bytes:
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
        0,
        struct.pack("!I", ip2int(src_ip)),
        struct.pack("!I", ip2int(dst_ip)),
    )
    csum = ip_checksum(header)
    header = header[:10] + struct.pack("!H", csum) + header[12:]
    return header

def tcp_header(src_port: int, dst_port: int, seq: int, ack: int, flags: int,
               win: int, payload_len: int, src_ip: str, dst_ip: str, options: bytes = b"") -> bytes:
    data_offset = (5 + len(options) // 4) << 4
    urg_ptr = 0
    hdr_wo_sum = struct.pack("!HHIIHHHH",
        src_port, dst_port, seq, ack,
        (data_offset << 8) | flags,
        win, 0, urg_ptr
    ) + options
    csum = tcp_checksum(struct.pack("!I", ip2int(src_ip)),
                        struct.pack("!I", ip2int(dst_ip)),
                        hdr_wo_sum, b"\x00" * payload_len)
    hdr = struct.pack("!HHIIHHHH",
        src_port, dst_port, seq, ack,
        (data_offset << 8) | flags,
        win, csum, urg_ptr
    ) + options
    return hdr

def build_packet(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b"", ip_id=0x1234, ttl=64) -> bytes:
    eth = eth_header(src_mac, dst_mac)
    tcp = tcp_header(src_port, dst_port, seq, ack, flags, WIN, len(payload), src_ip, dst_ip)
    ip_total = 20 + len(tcp) + len(payload)
    iphdr = ip_header(src_ip, dst_ip, ip_total, ttl=ttl, identification=ip_id)
    return eth + iphdr + tcp + payload

# -------------------------
# PCAP writer
# -------------------------
def write_pcap(packets: List[Tuple[float, bytes]], path: str):
    gh = struct.pack("<IHHIIII",
        0xa1b2c3d4,  # magic
        2, 4,
        0, 0,
        65535,
        1)  # ETH
    with open(path, "wb") as f:
        f.write(gh)
        if not packets:
            return
        for ts, frame in packets:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            f.write(frame)

# -------------------------
# Parâmetros do cenário
# -------------------------
CLIENT_MAC = bytes.fromhex("001122334455")
SERVER_MAC = bytes.fromhex("aabbccddeeff")
CLIENT_IP = "10.0.0.2"
SERVER_IP = "10.0.0.1"
CLIENT_PORT = 50000
SERVER_PORT = 80

FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10

MSS = 1460
WIN = 64240

# Timings (ajustáveis)
BASE_DT = 0.02
BURST_SPACING = 0.005
RTT_GAP = 0.04

# -------------------------
# Construção do trace
# -------------------------
def main():
    # garante diretório
    os.makedirs(OUT_DIR, exist_ok=True)

    pkts = []
    base_time = time.time()
    t = 0.0

    # SEQs iniciais
    cli_seq = 5000
    srv_seq = 1000

    # 1) 3-way handshake
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq, 0, FLAG_SYN)))
    t += BASE_DT
    pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_SYN|FLAG_ACK)))
    srv_seq += 1
    t += BASE_DT
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_ACK)))
    t += BASE_DT

    # 2) HTTP GET
    http_get = b"GET /bigfile.bin HTTP/1.1\r\nHost: demo.example\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\n"
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_PSH|FLAG_ACK, http_get)))
    cli_seq += len(http_get)
    t += BASE_DT
    # servidor ack do GET
    pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_ACK)))
    t += BASE_DT

    # 3) Slow start: rajadas 1,2,4,8
    slow_phases = [1, 2, 4, 8]
    # track cwnd in MSS units: after 1,2,4,8 => cwnd = 8*MSS at end of slow-start
    for burst_size in slow_phases:
        for i in range(burst_size):
            payload = b"A" * MSS
            # Na rajada de 8 vamos "marcar" o índice que será perdido (por exemplo i == 4)
            # mas só vamos efetivamente "não enviar" esse pacote (simular perda) dentro da fase de 8.
            pkt = build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_ACK|FLAG_PSH, payload)
            pkts.append((base_time + t, pkt))
            srv_seq += len(payload)
            t += BURST_SPACING
        # gap de RTT, cliente ACK cumulativo
        t += RTT_GAP
        pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_ACK)))
        t += BASE_DT

    # Agora repetimos a última fase (8 segments) mas simulando perda de 1 segmento para causar 3 dup ACKs
    # Para ficar claro no trace, vamos gerar uma segunda rajada de 8 onde o N-ésimo pacote é "perdido".
    # Primeiro definimos alguns variáveis de controle do TCP (simulados)
    # cwnd (em MSS) = 8 no final do slow-start; ssthresh será metade quando ocorrer perda
    cwnd_mss = 8
    ssthresh_mss = max(1, cwnd_mss // 2)

    # Segunda rajada de 8 com perda no índice drop_idx
    drop_idx = 4  # 0-based -> o 5º pacote será "perdido"
    start_seq_before_burst = srv_seq
    burst_sent = []
    for i in range(8):
        if i == drop_idx:
            # simulamos perda: NÃO adicionamos o pacote na lista pkts (ou seja, não "enviaremos" este)
            # mas avançamos o contador de seq? não — seq NÃO é avançado (servidor não envia), então srv_seq permanece.
            burst_sent.append(None)
            # deixamos uma pequena lacuna no tempo para realismo
            t += BURST_SPACING
            continue
        payload = b"C" * MSS
        pkt = build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_ACK|FLAG_PSH, payload)
        pkts.append((base_time + t, pkt))
        burst_sent.append((srv_seq, len(payload)))
        srv_seq += len(payload)
        t += BURST_SPACING

    # Cliente recebe os primeiros pacotes até a lacuna e envia ACK cumulativo para o último contíguo,
    # depois envia DUP ACKs à medida que recebe out-of-order packets.
    # Enviamos ACK após o primeiro bloco recebido (cumulative up to first good seg after start)
    # Determine the receive point: the sequence the receiver expects (start_seq_before_burst if first lost earlier)
    # For simplicity: assume first received of this burst is at burst_sent[0], and missing seq = that seq + MSS
    # Build an ACK for the last in-order byte:
    # find first non-None to compute missing_seq
    first_ok = None
    for entry in burst_sent:
        if entry is not None:
            first_ok = entry
            break
    if first_ok is None:
        # shouldn't happen, fallback
        first_ok = (start_seq_before_burst, MSS)
    # cumulative ack up to end of first_ok
    cumul_ack = first_ok[0] + first_ok[1]
    # ACK that advances to the first_ok end
    t += RTT_GAP
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, cumul_ack, FLAG_ACK)))
    t += BASE_DT

    # Now client receives out-of-order later packets (they were sent after the missing one),
    # and thus sends 3 duplicate ACKs for the missing sequence number (cumul_ack is the missing start).
    # We will send 3 dup ACKs spaced slightly.
    dup_count = 3
    for _ in range(dup_count):
        t += BURST_SPACING
        pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, cumul_ack, FLAG_ACK)))
    t += BASE_DT

    # Server detects 3 dupACKs -> fast retransmit of the missing segment (the one at missing_seq)
    missing_seq = cumul_ack  # where the missing seg should start
    # Fast retransmit: send the missing MSS payload
    retrans_payload = b"R" * MSS
    t += BURST_SPACING
    pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, missing_seq, cli_seq+1, FLAG_ACK|FLAG_PSH, retrans_payload)))
    # advance srv_seq because server sent the retransmitted segment
    srv_seq = max(srv_seq, missing_seq + MSS)
    t += BASE_DT

    # Client ACKs cumulatively up to end of that burst (assume after retransmission it can ack all)
    end_of_burst_seq = start_seq_before_burst + 8 * MSS
    t += RTT_GAP
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, end_of_burst_seq, FLAG_ACK)))
    t += BASE_DT

    # Now simulate congestion avoidance: ssthresh = cwnd/2, cwnd = ssthresh (in MSS units)
    cwnd_mss = ssthresh_mss
    # simulate some RTTs in congestion avoidance, where cwnd increases by +1 MSS per RTT
    # we'll simulate 4 RTTs in avoidance
    avoidance_rtts = 4
    for rtt_idx in range(avoidance_rtts):
        # send 'cwnd_mss' segments in this RTT
        for i in range(cwnd_mss):
            payload = b"D" * MSS
            pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_ACK|FLAG_PSH, payload)))
            srv_seq += len(payload)
            t += BURST_SPACING
        # client sends one cumulative ACK after RTT
        t += RTT_GAP
        pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_ACK)))
        t += BASE_DT
        # linear increase of cwnd by 1 MSS per RTT
        cwnd_mss += 1

    # 5) Encerramento
    pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_FIN|FLAG_ACK)))
    srv_seq += 1
    t += BASE_DT
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_ACK)))
    t += BASE_DT
    pkts.append((base_time + t, build_packet(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cli_seq+1, srv_seq, FLAG_FIN|FLAG_ACK)))
    cli_seq += 1
    t += BASE_DT
    pkts.append((base_time + t, build_packet(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, srv_seq, cli_seq+1, FLAG_ACK)))
    t += BASE_DT

    # grava pcap
    write_pcap(pkts, PCAP_FILE)
    print("PCAP gerado em:", PCAP_FILE)

if __name__ == "__main__":
    main()
