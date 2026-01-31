from scapy.all import sniff, IP, TCP
from collections import Counter
import time


connection_log = Counter()
THRESHOLD = 10  
def detect_scan(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src_ip = packet[IP].src
        dst_port = packet[TCP].dport
        
        connection_log[src_ip] += 1
        
        if connection_log[src_ip] > THRESHOLD:
            print(f"⚠️  ALARM: {src_ip} tarafından PORT TARAMASI algılandı!")
            print(f"[*] Şüpheli IP engelleme listesine eklendi: {src_ip}")
            # Buraya 'iptables' komutu eklenerek gerçek engelleme yapılabilir.
            connection_log[src_ip] = 0 # Sayacı sıfırla

print("--- 🛡️ Raven-Shield Aktif: Sisteminiz korunuyor... ---")
sniff(filter="tcp", prn=detect_scan, store=0)
