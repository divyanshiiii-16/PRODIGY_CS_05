
from scapy.all import sniff, IP, Raw

def packet_callback(pkt):
    if IP in pkt:
        src, dst, proto = pkt[IP].src, pkt[IP].dst, pkt[IP].proto
        proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, str(proto))
        print(f"\n🌐 Packet Captured:")
        print(f"   Source IP      : {src}")
        print(f"   Destination IP : {dst}")
        print(f"   Protocol       : {proto_name}")
        if Raw in pkt:
            data = pkt[Raw].load[:50]
            print(f"   Payload (hex)  : {data.hex()}")

if __name__ == "__main__":
    print("🔍 Starting Packet Sniffer (10 packets). Ctrl+C to stop.")
    sniff(prn=packet_callback, count=10)
