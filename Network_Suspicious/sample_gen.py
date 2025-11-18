from scapy.all import *
import random
import time
import os

# เก็บ packet ทั้งหมดไว้ใน list นี้
packet_list = []
start_time = time.time()

print("กำลังสร้าง Packet จำลองการโจมตี...")

# 1. จำลอง ARP Spoofing (IP เดิม แต่เปลี่ยน MAC)
# Packet แรก
arp1 = Ether()/ARP(op=2, psrc="192.168.1.1", hwsrc="aa:bb:cc:dd:ee:ff", pdst="192.168.1.100")
arp1.time = start_time
packet_list.append(arp1)

# Packet สอง (เวลาผ่านไป 1 วิ MAC เปลี่ยน)
arp2 = Ether()/ARP(op=2, psrc="192.168.1.1", hwsrc="11:22:33:44:55:66", pdst="192.168.1.100")
arp2.time = start_time + 1
packet_list.append(arp2)

# 2. จำลอง DNS Spoofing (ถามเว็บเดิม แต่ได้ IP ปลอม)
# ตอบครั้งที่ 1
dns1 = Ether()/IP(src="8.8.8.8", dst="192.168.1.100")/UDP(sport=53)/DNS(
    id=1, qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="1.2.3.4")
)
dns1.time = start_time + 2
packet_list.append(dns1)

# ตอบครั้งที่ 2 (IP เปลี่ยน)
dns2 = Ether()/IP(src="8.8.8.8", dst="192.168.1.100")/UDP(sport=53)/DNS(
    id=2, qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="99.99.99.99")
)
dns2.time = start_time + 3
packet_list.append(dns2)

# 3. จำลอง DHCP Spoofing (มี Server เถื่อนมาแจก IP)
# Server จริง
dhcp1 = Ether()/IP()/UDP()/BOOTP(op=2)/DHCP(options=[('message-type', 'offer'), ('server_id', '192.168.1.1'), 'end'])
dhcp1.time = start_time + 4
packet_list.append(dhcp1)

# Server ปลอม
dhcp2 = Ether()/IP()/UDP()/BOOTP(op=2)/DHCP(options=[('message-type', 'offer'), ('server_id', '192.168.1.200'), 'end'])
dhcp2.time = start_time + 5
packet_list.append(dhcp2)

# 4. จำลอง ICMP Flood (ยิง Ping รัวๆ)
for i in range(150): # วนลูปสร้าง 150 packet
    # สุ่ม IP คนยิง
    random_ip = f"192.168.1.{random.randint(10, 20)}"
    ping_pkt = Ether()/IP(src=random_ip, dst="192.168.1.100")/ICMP()
    ping_pkt.time = start_time + 6 + (i * 0.01) # เวลาขยับนิดหน่อย
    packet_list.append(ping_pkt)

# บันทึกลงไฟล์
current_dir = os.path.dirname(os.path.abspath(__file__))
save_path = os.path.join(current_dir, 'sample/attack_test.pcap')

wrpcap(save_path, packet_list)
print(f"สร้างไฟล์ทดสอบเสร็จแล้วที่: {save_path}")