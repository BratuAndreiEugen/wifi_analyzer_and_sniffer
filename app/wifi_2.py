
import sys
import threading
import struct
import time
from scapy.all import *
from tkinter import *
from tkinter import ttk
# TODO
# Extract all possible fields on each layer for managed mode
# Cleanup code
# Check theory
class WiFiSniffer:
    def __init__(self, interface):
        self.interface = interface
        self.mode = self.get_interface_mode(self.interface)
        self.sniff_thread = threading.Thread(target=self.start_sniffing, daemon=True)
        self.sniff_thread.start()
        # threading.Thread(target=self.channel_hopper, daemon=True).start()
    
    def channel_hopper(self):
        channels = [1, 6, 11, 2, 7, 12, 3, 8, 13, 4, 9, 5, 10]
        while True:
            for channel in channels:
                try:
                    subprocess.Popen(
                        ["iw", "dev", self.interface, "set", "channel", str(channel)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL
                    )
                except Exception as e:
                    print(f"Hopper Error: {e}")
                time.sleep(1)

    def format_mac(self, bytes_addr):
        return ':'.join(format(b, '02x') for b in bytes_addr).upper()
    
    def format_ipv6(self, bytes_addr):
        return socket.inet_ntop(socket.AF_INET6, bytes_addr)
    
    def format_ipv4(self, bytes_addr):
        return socket.inet_ntoa(bytes_addr)
    
    def get_interface_mode(self, interface):
        try:
            output = subprocess.check_output(["iw", "dev", interface, "info"]).decode()
            for line in output.split('\n'):
                if "type" in line:
                    return line.strip().split(" ")[1]
        except:
            return "Unknown"

    def parse_packet(self, pkt):
        packet_info = {
            "interface_mode": self.mode,
            "source_mac": "-",
            "dest_mac": "-",
            "ipv": "-",
            "ipv4": {},
            "source_ip": "-",
            "dest_ip": "-",
            "protocol": "-",
            "tcp": {},
            "source_port": "-",
            "dest_port": "-"
        }

        try:
            packet_bytes = bytes(pkt)
            if self.mode == "monitor":
                if len(packet_bytes) < 4: return

                rt_len = struct.unpack('<H', packet_bytes[2:4])[0]
                dot11_start = rt_len

                if len(packet_bytes) < dot11_start + 24: return

                dst_mac = self.format_mac(packet_bytes[dot11_start+4 : dot11_start+10])
                src_mac = self.format_mac(packet_bytes[dot11_start+10 : dot11_start+16])
    
                packet_info["dest_mac"] = dst_mac
                packet_info["source_mac"] = src_mac

            else:
                if len(packet_bytes) < 14: return
                eth_header = struct.unpack("!6s6sH", packet_bytes[:14])
                dst_mac, src_mac = self.format_mac(eth_header[0]), self.format_mac(eth_header[1])
                eth_type = eth_header[2]
                ip_start = 14

                packet_info["source_mac"] = src_mac
                packet_info["dest_mac"] = dst_mac

                if eth_type == 0x0800:
                    packet_info["ipv"] = "IPv4"
                    ipv4_header = struct.unpack("! B B H H H B B H 4s 4s", packet_bytes[ip_start:ip_start+20])

                    # 1. Version & IHL (Internet Header Length)
                    version_and_ihl = ipv4_header[0]
                    packet_info["ipv4"]["version"] = version_and_ihl >> 4
                    ihl = version_and_ihl & 0xF
                    packet_info["ipv4"]["ihl"] = ihl

                    # 2. DSCP & ECN (Type of Service)
                    dscp_ecn = ipv4_header[1]
                    packet_info["ipv4"]["dscp"] = dscp_ecn >> 2              # High 6 bits
                    packet_info["ipv4"]["ecn"] = dscp_ecn & 0x3              # Low 2 bits

                    # 3. Total Length
                    total_length = ipv4_header[2]
                    packet_info["ipv4"]["total_length"] = total_length

                    # 4. Identification
                    packet_info["ipv4"]["identification"] = ipv4_header[3]

                    # 5. Flags & Fragment Offset
                    flags_offset = ipv4_header[4]
                    packet_info["ipv4"]["flags"] = flags_offset >> 13        # High 3 bits
                    packet_info["ipv4"]["fragment_offset"] = flags_offset & 0x1FFF  # Low 13 bits

                    # 6. TTL, Protocol, Checksum
                    packet_info["ipv4"]["ttl"] = ipv4_header[5]
                    proto_num = ipv4_header[6]
                    packet_info["ipv4"]["checksum"] = hex(ipv4_header[7])

                    packet_info["protocol"] = {6:"TCP", 17:"UDP", 58:"ICMPv6"}.get(proto_num, f"Other({proto_num})")

                    # 7. Source and Destination IP
                    packet_info["source_ip"] = self.format_ipv4(ipv4_header[8])
                    packet_info["dest_ip"] = self.format_ipv4(ipv4_header[9])

                    ip_payload = packet_bytes[ip_start + ihl*4:]
                    if proto_num == 17:
                        packet_info["source_port"], packet_info["dest_port"] = struct.unpack("!HH", ip_payload[:4])
                    if proto_num == 6:
                        # ! (Big Endian) H (Src) H (Dst) I (Seq) I (Ack) B (Offset/Reserved) B (Flags) H (Win) H (Sum) H (Urg)
                        tcp_header = struct.unpack("! H H I I B B H H H", ip_payload[:20])
                        
                        src_port, dst_port = tcp_header[0], tcp_header[1]
                        packet_info["source_port"] = src_port
                        packet_info["dest_port"] = dst_port

                        packet_info["seq_number"] = tcp_header[2]
                        packet_info["ack_number"] = tcp_header[3]
                        data_offset = tcp_header[4] >> 4
                        packet_info["data_offset"] = data_offset
                        packet_info["CWR"] = (tcp_header[5] >> 7) & 1
                        packet_info["ECE"] = (tcp_header[5] >> 6) & 1
                        packet_info["URG"] = (tcp_header[5] >> 5) & 1
                        packet_info["ACK"] = (tcp_header[5] >> 4) & 1
                        packet_info["PSH"] = (tcp_header[5] >> 3) & 1
                        packet_info["RST"] = (tcp_header[5] >> 2) & 1
                        packet_info["SYN"] = (tcp_header[5] >> 1) & 1
                        packet_info["FIN"] = tcp_header[5] & 1
                        packet_info["window_size"] = tcp_header[6]
                        packet_info["checksum"] = hex(tcp_header[7])
                        packet_info["urgent_pointer"] = tcp_header[8]

                        if src_port == 80 or dst_port == 80:
                            payload = ip_payload[data_offset * 4:]
                            print(f"\n--- HTTP CONTENT ({len(payload)} bytes) ---")
                            ascii_payload = "".join(chr(b) if 32 <= b <= 126 or b in [10, 13] else "." for b in payload)
                            print(ascii_payload)
                            print("-" * 30)

                    
                elif eth_type == 0x86DD:
                    packet_info["ipv"] = "IPv6"
                    # Format: ! (Network) I (V/TC/FL) H (Payload Len) B (Next Header) B (Hop Limit) 16s (Src) 16s (Dst)
                    ipv6_header = struct.unpack("! I H B B 16s 16s", packet_bytes[ip_start:ip_start+40])
            
                    packet_info["source_ip"] = self.format_ipv6(ipv6_header[4])
                    packet_info["dest_ip"] = self.format_ipv6(ipv6_header[5])
            
                    proto_num = ipv6_header[2] # Next Header field
                    packet_info["protocol"] = {6:"TCP", 17:"UDP", 58:"ICMPv6"}.get(proto_num, f"Other({proto_num})")
        
            print(packet_info)
        except Exception as e:
            print("[ERR] ", e)
    
    def start_sniffing(self):
        sniff(iface=self.interface, prn=self.parse_packet, store=0)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("How to use: sudo pythonx wifi_2.py <wireless_interface>")
        sys.exit(1)
        
    app = WiFiSniffer(sys.argv[1])

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping...")