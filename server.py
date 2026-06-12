# server.py 运行命令: python server.py 监听端口号
import socket
import struct
import random
from datetime import datetime
import sys

# ================= 可配置参数 =================
MAGIC = 0xABCD
TYPE_CONN_REQ = 0
TYPE_DATA = 1
TYPE_ACK = 2
HEAD_FORMAT = '!HBHHHH'
HEAD_SIZE = struct.calcsize(HEAD_FORMAT)
VALID_XOR = 0x5A3C
SERVER_DROP_RATE = 0.2  # 应用层模拟20%丢包率
LOG_FILE = "server_log.txt"

def write_log(event_detail):
    """写入日志，带毫秒级时间戳"""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{now_str}] {event_detail}\n")

def main():
    if len(sys.argv) != 2:
        print("启动用法: python server.py 监听端口")
        sys.exit(1)
    listen_port = int(sys.argv[1])
    # 创建UDP Socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", listen_port))
    sock.setblocking(False)
    print(f"服务器启动，监听0.0.0.0:{listen_port}，等待客户端连接...")
    open(LOG_FILE, "w", encoding="utf-8").close()  # 清空历史日志
    write_log("服务器初始化完成，开始监听")

    # 阶段1：连接建立校验
    conn_ok = False
    client_addr = None
    expect_seq = 1
    while not conn_ok:
        try:
            data, addr = sock.recvfrom(4096)
            client_addr = addr
            if len(data) < HEAD_SIZE:
                write_log("收到数据包长度不足头部，直接丢弃")
                continue
            magic, pkt_type, sid, _, _, _ = struct.unpack(HEAD_FORMAT, data[:HEAD_SIZE])
            if magic != MAGIC or pkt_type != TYPE_CONN_REQ:
                continue
            write_log(f"收到来自{addr}的连接请求，StudentID字段值={sid}")
            # 校验StudentID合法性
            raw_last4 = sid ^ VALID_XOR
            if 0 <= raw_last4 <= 9999:
                write_log(f"校验通过，原始学号后四位{raw_last4}，允许建立连接")
                ack_header = struct.pack(HEAD_FORMAT, MAGIC, TYPE_ACK, 0, 0, 1, 0)
                sock.sendto(ack_header, addr)
                conn_ok = True
                print("客户端连接建立成功，进入数据接收阶段")
            else:
                print(f"连接拒绝：StudentID校验失败，还原后{raw_last4}超出0-9999范围")
                write_log(f"拒绝连接：非法StudentID还原值{raw_last4}")
        except BlockingIOError:
            continue

    # 阶段2：GBN协议数据接收（累积确认+随机丢包）
    print("开始接收客户端数据报文...")
    while True:
        try:
            data, addr = sock.recvfrom(4096)
            if addr != client_addr or len(data) < HEAD_SIZE:
                continue
            magic, pkt_type, _, seq, _, _ = struct.unpack(HEAD_FORMAT, data[:HEAD_SIZE])
            if magic != MAGIC or pkt_type != TYPE_DATA:
                continue
            write_log(f"收到数据报文seq={seq}，当前期待序号{expect_seq}")
            # 应用层模拟随机丢包
            if random.random() < SERVER_DROP_RATE:
                write_log(f"模拟丢包：丢弃seq={seq}报文，不返回ACK")
                continue
            # 按序接收则更新期待序号，否则重传最新累积ACK
            if seq == expect_seq:
                expect_seq += 1
                write_log(f"按序接收seq={seq}，更新期待序号为{expect_seq}，发送ACK={expect_seq}")
            else:
                write_log(f"乱序收到seq={seq}，重传最新ACK={expect_seq}")
            ack_pkt = struct.pack(HEAD_FORMAT, MAGIC, TYPE_ACK, 0, 0, expect_seq, 0)
            sock.sendto(ack_pkt, client_addr)
        except BlockingIOError:
            continue

if __name__ == "__main__":
    main()