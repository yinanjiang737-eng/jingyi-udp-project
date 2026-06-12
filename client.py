# client.py 运行命令: python client.py 服务器IP 服务器端口
import socket
import struct
import sys
from datetime import datetime
import pandas as pd

MY_STU_LAST4 = 2223
STUDENT_ID = MY_STU_LAST4 ^ 0x5A3C
TOTAL_NEED_PKT = 30        # 需要可靠交付的总数据包数
PER_PKT_DATA_LEN = 80      # 单包载荷80B
WINDOW_TOTAL_BYTE = 400    # 发送窗口总字节
WINDOW_MAX_PKT = WINDOW_TOTAL_BYTE // PER_PKT_DATA_LEN  # 窗口最多5个包
TIMEOUT_MS = 300           # 超时时间300ms

MAGIC = 0xABCD
TYPE_CONN_REQ = 0
TYPE_DATA = 1
TYPE_ACK = 2
HEAD_FORMAT = '!HBHHHH'
HEAD_SIZE = struct.calcsize(HEAD_FORMAT)
LOG_FILE = "client_log.txt"

def write_log(event_detail):
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{now_str}] {event_detail}\n")

def get_byte_scope(seq):
    """计算单个数据包对应的全局字节区间"""
    start = (seq - 1) * PER_PKT_DATA_LEN
    end = seq * PER_PKT_DATA_LEN - 1
    return start, end

def main():
    if len(sys.argv) != 3:
        print("启动用法: python client.py 服务器IP 服务器端口")
        sys.exit(1)
    srv_ip, srv_port = sys.argv[1], int(sys.argv[2])
    srv_addr = (srv_ip, srv_port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    open(LOG_FILE, "w", encoding="utf-8").close()
    write_log("客户端初始化完成")

    # 阶段1：发起连接建立
    print("向服务器发起连接请求...")
    conn_pkt = struct.pack(HEAD_FORMAT, MAGIC, TYPE_CONN_REQ, STUDENT_ID, 0, 0, 0)
    sock.sendto(conn_pkt, srv_addr)
    write_log(f"发送连接请求，StudentID={STUDENT_ID}（学号后4位{MY_STU_LAST4}异或0x5A3C）")
    # 等待连接确认
    while True:
        try:
            data, _ = sock.recvfrom(4096)
            if len(data)>=HEAD_SIZE:
                magic, typ, _, _, _, _ = struct.unpack(HEAD_FORMAT, data[:HEAD_SIZE])
                if magic==MAGIC and typ==TYPE_ACK:
                    print("收到连接确认，连接建立成功！")
                    write_log("收到连接ACK，正式进入数据传输阶段")
                    break
        except BlockingIOError:
            continue

    # 阶段2：GBN滑动窗口可靠传输
    base = 1                # 窗口起始未确认序号
    next_send = 1           # 下一个待发送序号
    send_timestamp = dict() # 记录已发送未确认包的发送时间 {seq: 毫秒时间戳}
    rtt_records = []        # 存储所有有效RTT数据
    total_udp_sent = 0      # 实际发送UDP总包数（含重传）
    dummy_data = b'#'*PER_PKT_DATA_LEN # 数据包填充内容

    print(f"启动GBN传输，需交付{TOTAL_NEED_PKT}个包，窗口最多容纳{WINDOW_MAX_PKT}个未确认包")
    while base <= TOTAL_NEED_PKT:
        # 1. 填充发送窗口
        while next_send < base + WINDOW_MAX_PKT and next_send <= TOTAL_NEED_PKT:
            s, e = get_byte_scope(next_send)
            header = struct.pack(HEAD_FORMAT, MAGIC, TYPE_DATA, 0, next_send, 0, PER_PKT_DATA_LEN)
            pkt = header + dummy_data
            sock.sendto(pkt, srv_addr)
            ts = datetime.now().timestamp() * 1000
            send_timestamp[next_send] = ts
            total_udp_sent += 1
            print(f"第 {next_send} 个（第 {s}~{e} 字节）client端已经发送")
            write_log(f"发送数据seq={next_send}，字节区间{s}~{e}，累计发送UDP包{total_udp_sent}")
            next_send += 1
        
        # 2. 接收ACK，做累积确认处理
        try:
            data, _ = sock.recvfrom(4096)
            if len(data) < HEAD_SIZE:
                raise BlockingIOError
            magic, typ, _, _, ack_num, _ = struct.unpack(HEAD_FORMAT, data[:HEAD_SIZE])
            if magic!=MAGIC or typ!=TYPE_ACK or ack_num <= base:
                raise BlockingIOError
            now_ts = datetime.now().timestamp() * 1000
            # 批量确认base~ack_num-1的所有包
            for ack_seq in range(base, ack_num):
                if ack_seq in send_timestamp:
                    rtt = now_ts - send_timestamp[ack_seq]
                    rtt_records.append(rtt)
                    s, e = get_byte_scope(ack_seq)
                    print(f"第 {ack_seq} 个（第 {s}~{e} 字节）server端已经收到，RTT 是 {rtt:.2f} ms")
                    write_log(f"ACK确认seq={ack_seq}，RTT={rtt:.2f}ms")
                    del send_timestamp[ack_seq]
            base = ack_num
        except BlockingIOError:
            pass
        
        # 3. 超时检测，GBN重传整个窗口未确认内容
        now_ts = datetime.now().timestamp() * 1000
        timeout_seqs = [seq for seq in send_timestamp if now_ts - send_timestamp[seq] > TIMEOUT_MS]
        if timeout_seqs:
            write_log(f"检测到超时，窗口base={base}，重传{base}~{next_send-1}所有包")
            for re_seq in range(base, next_send):
                s, e = get_byte_scope(re_seq)
                header = struct.pack(HEAD_FORMAT, MAGIC, TYPE_DATA, 0, re_seq, 0, PER_PKT_DATA_LEN)
                pkt = header + dummy_data
                sock.sendto(pkt, srv_addr)
                send_timestamp[re_seq] = now_ts
                total_udp_sent += 1
                print(f"重传第 {re_seq} 个（第 {s}~{e} 字节）数据包")
                write_log(f"超时重传seq={re_seq}，累计发送UDP包{total_udp_sent}")
    
    # 4. 全部传输完成，输出统计汇总
    print("\n========== 全部30个包传输完成 汇总统计 ==========")
    loss_rate = (TOTAL_NEED_PKT / total_udp_sent) * 100
    print(f"丢包率：{loss_rate:.2f}% （需交付包数30，实际发送UDP包{total_udp_sent}个）")
    # pandas统计RTT指标
    rtt_series = pd.Series(rtt_records)
    print(f"最大RTT：{rtt_series.max():.2f} ms")
    print(f"最小RTT：{rtt_series.min():.2f} ms")
    print(f"平均RTT：{rtt_series.mean():.2f} ms")
    print(f"RTT标准差：{rtt_series.std():.2f} ms")
    write_log("所有数据包全部确认，传输结束")
    write_log(f"汇总：总UDP发送数{total_udp_sent}，丢包率{loss_rate:.2f}%，最大/最小/平均/标准差RTT分别为{rtt_series.max():.2f}/{rtt_series.min():.2f}/{rtt_series.mean():.2f}/{rtt_series.std():.2f}")

if __name__ == "__main__":
    main()