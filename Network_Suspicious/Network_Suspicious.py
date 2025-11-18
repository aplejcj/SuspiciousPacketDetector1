from scapy.all import *
import pandas as pd
import matplotlib.pyplot as plt
import os
from datetime import datetime

# ฟังก์ชันหลัก
def main():
    # หา path ปัจจุบันของไฟล์นี้
    current_dir = os.path.dirname(os.path.abspath(__file__))
    pcap_file = os.path.join(current_dir, 'sample/attack_test.pcap')

    print(f"กำลังอ่านไฟล์: {pcap_file} ...")
    packets = rdpcap(pcap_file)

    # ตัวแปรเก็บข้อมูล
    ip_mac_map = {}      # เช็ค ARP
    mac_ip_map = {}      # เช็ค ARP
    dns_records = {}     # เช็ค DNS
    dhcp_servers = {}    # เช็ค DHCP
    icmp_count = {}      # เช็ค ICMP Flood (Ping)

    logs = [] # เก็บข้อความที่จะบันทึกลงไฟล์

    for pkt in packets:
        # แปลงเวลาให้ดูง่าย
        time_str = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S")

        # 1. ตรวจ ARP Spoofing
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:
            src_ip = pkt[ARP].psrc
            src_mac = pkt[ARP].hwsrc
            
            # เก็บประวัติ IP นี้คู่กับ MAC ไหนบ้าง
            if src_ip not in ip_mac_map:
                ip_mac_map[src_ip] = set()
            ip_mac_map[src_ip].add((src_mac, time_str))

            # เก็บประวัติ MAC นี้คู่กับ IP ไหนบ้าง
            if src_mac not in mac_ip_map:
                mac_ip_map[src_mac] = set()
            mac_ip_map[src_mac].add((src_ip, time_str))

        # 2. ตรวจ DNS Spoofing
        if pkt.haslayer(DNS) and pkt[DNS].qr == 1: # เป็น packet ตอบกลับ
            if pkt.haslayer(DNSQR):
                qname = pkt[DNSQR].qname.decode()
                answer_ip = pkt[DNS].an.rdata
                
                if qname not in dns_records:
                    dns_records[qname] = {}
                
                if answer_ip not in dns_records[qname]:
                    dns_records[qname][answer_ip] = []
                dns_records[qname][answer_ip].append(time_str)

        # 3. ตรวจ DHCP Spoofing
        if pkt.haslayer(DHCP):
            for opt in pkt[DHCP].options:
                if opt[0] == 'server_id':
                    server_ip = opt[1]
                    if server_ip not in dhcp_servers:
                        dhcp_servers[server_ip] = []
                    dhcp_servers[server_ip].append(time_str)

        # 4. ตรวจ ICMP Flood
        if pkt.haslayer(ICMP) and pkt[ICMP].type == 8 and pkt.haslayer(IP): # type 8 คือ echo request
            src_ip = pkt[IP].src
            if src_ip not in icmp_count:
                icmp_count[src_ip] = 0
            icmp_count[src_ip] += 1

    # --- สรุปผลและแสดงหน้าจอ ---
    
    # ARP Report
    logs.append("=== ผลการตรวจสอบ ARP Spoofing ===")
    print("\n=== ARP Spoofing ===")
    for ip, mac_list in ip_mac_map.items():
        # ถ้า 1 IP มีมากกว่า 1 MAC แสดงว่าผิดปกติ
        macs = set([m[0] for m in mac_list])
        if len(macs) > 1:
            msg = f"[เจอ!] IP {ip} เปลี่ยน MAC ไปมา: {macs}"
            print(msg)
            logs.append(msg)

    # DNS Report
    logs.append("\n=== ผลการตรวจสอบ DNS Spoofing ===")
    print("\n=== DNS Spoofing ===")
    for domain, answers in dns_records.items():
        # ถ้าเว็บเดียว แต่ได้ IP ตอบกลับหลายค่าผิดปกติ
        if len(answers) > 1:
            msg = f"[เจอ!] Domain {domain} มี IP ตอบกลับหลายค่า: {list(answers.keys())}"
            print(msg)
            logs.append(msg)

    # DHCP Report
    logs.append("\n=== ผลการตรวจสอบ DHCP Spoofing ===")
    print("\n=== DHCP Spoofing ===")
    if len(dhcp_servers) > 1:
        msg = f"[เจอ!] มี DHCP Server แจก IP มากกว่า 1 ตัว: {list(dhcp_servers.keys())}"
        print(msg)
        logs.append(msg)
    else:
        print("ปกติ: เจอ DHCP Server ตัวเดียว")

    # ICMP Report
    logs.append("\n=== ผลการตรวจสอบ ICMP Flood ===")
    print("\n=== ICMP Flood ===")
    plot_ip = []
    plot_count = []
    
    for ip, count in icmp_count.items():
        plot_ip.append(ip)
        plot_count.append(count)
        if count > 100: # ถ้าเกิน 100 แพ็กเก็ตถือว่าเยอะผิดปกติ
            msg = f"[เจอ!] IP {ip} ยิง Ping มาเยอะมาก: {count} แพ็กเก็ต"
            print(msg)
            logs.append(msg)

    # บันทึกผลลงไฟล์ text
    result_path = os.path.join(current_dir, 'result/detection_result.txt')
    with open(result_path, "w", encoding="utf-8") as f:
        for line in logs:
            f.write(line + "\n")
    print(f"\nบันทึกผลการตรวจสอบไว้ที่: {result_path}")

    # วาดกราฟ ICMP
    if len(plot_ip) > 0:
        plt.figure(figsize=(10, 5))
        plt.bar(plot_ip, plot_count, color='orange')
        plt.xlabel("IP Address")
        plt.ylabel("จำนวน Ping (แพ็กเก็ต)")
        plt.title("กราฟแสดงจำนวนการ Ping ของแต่ละ IP")
        
        # เซฟรูปกราฟ
        chart_path = os.path.join(current_dir, 'result/icmp_flood_chart.png')
        plt.savefig(chart_path)
        print(f"บันทึกกราฟไว้ที่: {chart_path}")
        plt.show()
    else:
        print("ไม่พบข้อมูล ICMP Ping")

if __name__ == "__main__":
    main()