import sys
import threading
import struct
import time
from scapy.all import *
from tkinter import *
from tkinter import ttk

import manuf.manuf as manuf

class WiFiAnalyzer:
    def __init__(self, root, interface):
        self.root = root
        self.root.title("Python WiFi Analyzer (Monitor Mode)")
        self.interface = interface
        self.networks = {}
        self.mac_parser = manuf.MacParser()

        self.setup_ui()

        self.tree.bind("<<TreeviewSelect>>", self.show_details)
        
        self.sniff_thread = threading.Thread(target=self.start_sniffing, daemon=True)
        self.sniff_thread.start()
        threading.Thread(target=self.channel_hopper, daemon=True).start()
        
        self.update_loop()

    def setup_ui(self):
        columns = ("SSID", "BSSID", "Signal", "Channel", "Frequency", "Security")
        self.tree = ttk.Treeview(self.root, columns=columns, show="headings", height=10)
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=100)
        self.tree.pack(fill=BOTH, expand=True, padx=10, pady=5)

        self.canvas = Canvas(self.root, height=250, bg="black")
        self.canvas.pack(fill=BOTH, expand=True, padx=10, pady=10)

    def show_details(self, event):
        selected_item = self.tree.selection()
        if not selected_item:
            return
        
        item_values = self.tree.item(selected_item)['values']
        bssid = item_values[1]
        
        if bssid not in self.networks:
            return
            
        data = self.networks[bssid]
        
        details_win = Toplevel(self.root)
        details_win.title(f"Details: {data['ssid']} ({bssid})")
        details_win.geometry("500x600")
        
        txt = Text(details_win, wrap=WORD, bg="#f0f0f0", font=("Consolas", 10))
        txt.pack(fill=BOTH, expand=True, padx=10, pady=10)
        
        display_text = f"--- General Info ---\n"
        display_text += f"SSID: {data['ssid']}\n"
        display_text += f"BSSID: {bssid}\n"
        display_text += f"Vendor: {data['vendor']}\n"
        display_text += f"Channel: {data['channel']}\n"
        display_text += f"Frequency: {data.get('freq', 'N/A')}\n\n"
        
        display_text += f"--- RadioTap ---\n"
        for key, val in data['radiotap'].items():
            display_text += f"{key}: {val}\n"
        
        display_text += f"\n--- Security (RSN) ---\n"
        display_text += f"Type: {', '.join(data['security'])}\n"
        display_text += f"Ciphers: {', '.join(data['ciphers'])}\n"
        display_text += f"Auth (AKM): {', '.join(data['akm'])}\n\n"
        
        display_text += f"--- Supported Rates ---\n"
        display_text += ", ".join(data.get('rates', []))
        
        txt.insert(END, display_text)
        txt.config(state=DISABLED)
    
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
                time.sleep(5)
    
    def parse_radiotap(self, pkt):
        def allign_offset(offset, field_size):
            if offset % field_size == 0:
                return offset
            return offset + (field_size - (offset % field_size))
        
        raw_pkt = bytes(pkt)
        radiotap_data = {}

        radiotap_data["rt_version"] = raw_pkt[0]
        radiotap_data["rt_length"] = struct.unpack('<H', raw_pkt[2:4])[0]
        
        present_flags = struct.unpack('<I', raw_pkt[4:8])[0]
        radiotap_data["present_flags"] = present_flags

        offset = 8
        
        if present_flags & (1 << 0):
            offset = allign_offset(offset, 8) 
            radiotap_data["rt_tsft"] = struct.unpack('<Q', raw_pkt[offset:offset+8])[0]
            offset += 8
        else:
            radiotap_data["rt_tsft"] = "not-parsed"
        
        if present_flags & (1 << 1):
            radiotap_data["rt_flags"] = raw_pkt[offset]
            offset += 1
        else:
            radiotap_data["rt_flags"] = "not-parsed"

        if present_flags & (1 << 2):
            radiotap_data["rt_rate"] = raw_pkt[offset]
            offset += 1
        else:
            radiotap_data["rt_rate"] = "not-parsed"

        if present_flags & (1 << 3):
            offset = allign_offset(offset, 2) 
            radiotap_data["rt_freq"] = struct.unpack('<H', raw_pkt[offset:offset+2])[0] 
            radiotap_data["rt_ch_flags"] = struct.unpack('<H', raw_pkt[offset+2:offset+4])[0]
            offset += 4
        else:
            radiotap_data["rt_freq"] = "not-parsed" 
            radiotap_data["rt_ch_flags"] = "not-parsed"

        if present_flags & (1 << 4):
            offset = allign_offset(offset, 2)  
            radiotap_data["rt_fhss"] = struct.unpack('<H', raw_pkt[offset:offset+2])[0]
            offset += 2
        else:
            radiotap_data["rt_fhss"] = "not-parsed"
        

        if present_flags & (1 << 5):
            radiotap_data["rt_antsignal"] = struct.unpack('b', raw_pkt[offset:offset+1])[0]
            offset += 1
        else:
            radiotap_data["rt_antsignal"] = "not-parsed"
    
        return radiotap_data
    
    def parse_rsn(self, info, data):
        if len(info) < 2:
            return

        data["security"].add("WPA2") 
        
        if len(info) < 8:
            return

        pairwise_cipher_count = struct.unpack('<H', info[6:8])[0]

        if pairwise_cipher_count > 0 and len(info) >= 12:
            cipher_type = info[11] 
            cipher_map = {2: "TKIP", 4: "AES-CCMP", 5: "AES-GCMP"}
            data["ciphers"].add(cipher_map.get(cipher_type, "Unknown"))

        auth_suite_count_pos = 8 + (pairwise_cipher_count * 4)
        
        if len(info) < auth_suite_count_pos + 2:
            return

        auth_suite_count = struct.unpack('<H', info[auth_suite_count_pos : auth_suite_count_pos + 2])[0]
        
        if len(info) < auth_suite_count_pos + 2 + (auth_suite_count * 4):
            return

        for i in range(auth_suite_count):
            akm_type = info[auth_suite_count_pos + 2 + (i * 4) + 3]
            if akm_type == 2: data["akm"].add("PSK")
            if akm_type == 8 or akm_type == 18: 
                data["akm"].add("SAE (WPA3)")
                data["security"].add("WPA3")
    
    def parse_packet(self, pkt):
        
        raw = bytes(pkt)
        radiotap_data = self.parse_radiotap(pkt)

        dot11_start = radiotap_data["rt_length"]
        if dot11_start >= len(raw):
            print("[ERR] Frame too small")
            return
        frame_control_1 = raw[dot11_start]
        frame_control_2 = raw[dot11_start + 1]
        frame_type = (frame_control_1 >> 2) & 0x03
        frame_subtype = (frame_control_1 >> 4) & 0x0F
        if not (frame_type == 0 and (frame_subtype == 8 or frame_subtype == 5)):
            return

        bssid_raw = raw[dot11_start + 16 : dot11_start + 22]
        bssid = ":".join(f"{b:02x}" for b in bssid_raw)
        print("Network: ", bssid, " | Signal: ", radiotap_data["rt_antsignal"])
        
        data = {
            "radiotap": radiotap_data,
            "vendor": "Unknown",
            "ssid": "Hidden", 
            "channel": 0, 
            "freq": "Unknown", 
            "security": set(), 
            "ciphers": set(), 
            "akm": set(),
            "rates": []
        }
        
        data["vendor"] = self.mac_parser.get_manuf(bssid) or "Unknown"

        ie_start = dot11_start + 24 + 12
        pos = ie_start

        while pos + 2 < len(raw):
            eid = raw[pos]
            elen = raw[pos + 1]
            eval = raw[pos + 2 : pos + 2 + elen]
            
            if eid == 0:
                data["ssid"] = eval.decode(errors="ignore") if elen > 0 else "Hidden"
                
            elif eid == 3:
                data["channel"] = eval[0]
                data["freq"] = "2.4GHz" if data["channel"] <= 13 else "5GHz"
                
            elif eid == 48:
                self.parse_rsn(eval, data)

            elif eid == 1 or eid == 50:
                rates = []
                for b in eval:
                    rate_mbps = (b & 0x7f) * 0.5
                    rates.append(f"{rate_mbps} Mbps")
                if "rates" not in data:
                    data["rates"] = []
                data["rates"].extend(rates)
            
            pos += 2 + elen

        print(data)
        self.networks[bssid] = data
                
    def start_sniffing(self):
        sniff(iface=self.interface, prn=self.parse_packet, store=0)

    def get_signal_color(self, dbm):
        if dbm >= -50: return "green"
        if dbm >= -70: return "yellow"
        return "red"
    
    def draw_graph(self):
        self.canvas.delete("all")
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        
        legend_x = w - 150
        legend_y = 20
        
        self.canvas.create_text(legend_x, legend_y, text="Signal Strength:", fill="white", anchor=W, font=("Arial", 9, "bold"))
        
        legend_items = [
            ("Excellent (>-50 dBm)", "green"),
            ("Good (-50 to -70 dBm)", "yellow"),
            ("Weak (<-70 dBm)", "red")
        ]
        
        for i, (text, color) in enumerate(legend_items):
            offset_y = legend_y + 20 + (i * 20)
            self.canvas.create_rectangle(legend_x, offset_y, legend_x + 15, offset_y + 10, fill=color)
            self.canvas.create_text(legend_x + 25, offset_y + 5, text=text, fill="white", anchor=W, font=("Arial", 8))

        margin = 40
        step = (w - 2 * margin) / 13
        
        self.canvas.create_text(w/2, h-10, text="WiFi Channels (2.4 GHz)", fill="gray", font=("Arial", 9))
        
        for i in range(1, 14):
            x = margin + (i-1) * step
            self.canvas.create_text(x, h-30, text=str(i), fill="white")
            
        for bssid, data in self.networks.items():
            ch = data["channel"]
            if not ch or not (1 <= ch <= 13): continue 
            
            sig = data["radiotap"]["rt_antsignal"]
            norm_sig = max(0, sig + 100)
            height = (norm_sig / 70) * (h * 0.6) 
            
            center_x = margin + (ch-1) * step
            width_x = step * 2.5
            
            color = self.get_signal_color(sig)
            
            self.canvas.create_arc(
                center_x - width_x, h - 50 - height, 
                center_x + width_x, h - 50 + height,
                start=0, extent=180, outline=color, style=ARC, width=2
            )
            
            self.canvas.create_text(center_x, h - 60 - height, text=data["ssid"], fill="white", font=("Arial", 8))

    def update_loop(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
            
        try:
            thr_safe_networks = list(self.networks.items())
            for bssid, d in thr_safe_networks:
                self.tree.insert("", END, values=(d["ssid"], bssid, d["radiotap"]["rt_antsignal"], d["channel"], 
                                                d["radiotap"]["rt_freq"], "/".join(d["security"]) + "/" + "/".join(d["ciphers"]) + "/" + "/".join(d["akm"])))
        except:
            print("ERROR UPDATING TABLE")
        
        self.draw_graph()
        
        self.root.after(1000, self.update_loop)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("How to use: sudo pythonx wifi.py <wireless_interface>")
        sys.exit(1)
        
    root = Tk()
    app = WiFiAnalyzer(root, sys.argv[1])
    root.mainloop()