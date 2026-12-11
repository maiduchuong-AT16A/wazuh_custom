import socket
import json
import sys
from datetime import datetime

def simulate_local_analysisd():
    # Đường dẫn tới socket nhận cảnh báo của wazuh-agentd
    alerts_socket_path = "/var/ossec/queue/sockets/alerts_queue"
    
    # 1. Tạo gói tin JSON mô phỏng một cảnh báo (Alert) đã được phân tích
    alert_data = {
        "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S+0000"),
        "rule": {
            "id": 5712,
            "level": 10,
            "description": "sshd: brute force trying to get access to the system."
        },
        "location": "/var/log/auth.log",
        "full_log": "Jul 19 06:30:00 server sshd[123]: Failed password for invalid user admin from 192.168.99.102 port 2222 ssh2"
    }
    
    # Chuyển đổi dict sang chuỗi JSON
    json_str = json.dumps(alert_data)
    
    # 2. Đóng gói với tiền tố "A:" (Chữ ký của Hybrid Agent)
    payload = f"A:{json_str}"
    
    print(f"[*] Chuẩn bị gửi gói tin mô phỏng (Size: {len(payload)} bytes):")
    print(f"    {payload}\n")
    
    # 3. Gửi dữ liệu qua Unix Datagram Socket
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.sendto(payload.encode('utf-8'), alerts_socket_path)
        print(f"[+] THÀNH CÔNG: Đã ném gói tin vào socket '{alerts_socket_path}'.")
        print("[*] Tiến trình wazuh-agentd sẽ nhặt gói tin này, mã hóa và đẩy lên Wazuh Manager (cổng 1514).")
    except socket.error as e:
        print(f"[!] LỖI: Không thể gửi vào socket. Lỗi chi tiết: {e}")
        print("[!] Đảm bảo rằng wazuh-agentd đang chạy và socket alerts_queue tồn tại.")
        sys.exit(1)
    finally:
        sock.close()

if __name__ == "__main__":
    simulate_local_analysisd()
