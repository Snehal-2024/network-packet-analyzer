from scapy.all import sniff, IP, TCP, UDP

print("="*50)
print("     NETWORK PACKET ANALYZER")
print("="*50)

def analyze_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        protocol = "OTHER"

        if packet.haslayer(TCP):
            protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"

        print(f"[{protocol}] {src_ip} --> {dst_ip}")

print("Starting packet capture...\n")

sniff(prn=analyze_packet, count=20)

print("\nCapture complete.")