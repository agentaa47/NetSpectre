import os
import sys
import threading
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP
import customtkinter as ctk

ctk.set_appearance_mode("Dark")

class NetSpectreApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("NetSpectre // Mini Packet Sniffer")
        self.geometry("950x700")
        self.resizable(False, False)
        self.configure(fg_color="#080808")

        self.is_sniffing = False
        self.captured_packets = []

        self.header_label = ctk.CTkLabel(
            self, text="NETSPECTRE // LIVE NETWORK TRAFFIC SNIFFER", 
            font=ctk.CTkFont(family="Consolas", size=18, weight="bold"),
            text_color="#ff1a1a"
        )
        self.header_label.pack(pady=15)

        self.control_frame = ctk.CTkFrame(self, fg_color="#121212", border_color="#ff1a1a", border_width=1)
        self.control_frame.pack(fill="x", padx=20, pady=10)

        self.btn_start = ctk.CTkButton(
            self.control_frame, text="Start Sniffing", 
            fg_color="#ff1a1a", hover_color="#b30000", text_color="#ffffff",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.start_sniffing_thread
        )
        self.btn_start.pack(side="left", padx=15, pady=15)

        self.btn_stop = ctk.CTkButton(
            self.control_frame, text="Stop Sniffing", 
            fg_color="#330000", hover_color="#4d0000", text_color="#ff1a1a",
            border_color="#ff1a1a", border_width=1,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.stop_sniffing, state="disabled"
        )
        self.btn_stop.pack(side="left", padx=5, pady=15)

        self.btn_export = ctk.CTkButton(
            self.control_frame, text="Export Logs", 
            fg_color="#1a1a1a", hover_color="#333333", text_color="#ff1a1a",
            border_color="#ff1a1a", border_width=1,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.export_logs
        )
        self.btn_export.pack(side="left", padx=15, pady=15)

        self.status_lbl = ctk.CTkLabel(
            self.control_frame, text="STATUS: IDLE", 
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            text_color="#888888"
        )
        self.status_lbl.pack(side="right", padx=20)

        self.console_frame = ctk.CTkFrame(self, fg_color="#121212", border_color="#222222", border_width=1)
        self.console_frame.pack(fill="both", expand=True, padx=20, pady=10)

        self.textbox = ctk.CTkTextbox(
            self.console_frame, width=900, height=430, 
            fg_color="#000000", text_color="#ff3333",
            font=ctk.CTkFont(family="Consolas", size=12)
        )
        self.textbox.pack(fill="both", expand=True, padx=15, pady=15)
        self.textbox.insert("0.0", "[SYSTEM] NetSpectre ready. Click 'Start Sniffing' to capture live packets...\n")

    def packet_callback(self, packet):
        if not self.is_sniffing:
            return
        
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            proto = "UNKNOWN"
            
            if TCP in packet:
                proto = "TCP"
            elif UDP in packet:
                proto = "UDP"
            elif ICMP in packet:
                proto = "ICMP"
                
            log_line = f"[PACKET] Protocol: {proto:<5} | Src: {src_ip:<15} ---> Dst: {dst_ip:<15}\n"
            self.captured_packets.append(log_line)
            self.textbox.insert("end", log_line)
            self.textbox.see("end")

    def start_sniffing(self):
        self.is_sniffing = True
        self.status_lbl.configure(text="STATUS: CAPTURING...", text_color="#00ff66")
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        
        try:
            sniff(prn=self.packet_callback, store=False, stop_filter=lambda x: not self.is_sniffing)
        except Exception as e:
            self.textbox.insert("end", f"[ERROR] Sniffing failed (Are you root?): {str(e)}\n")
            self.stop_sniffing()

    def start_sniffing_thread(self):
        self.thread = threading.Thread(target=self.start_sniffing)
        self.thread.daemon = True
        self.thread.start()

    def stop_sniffing(self):
        self.is_sniffing = False
        self.status_lbl.configure(text="STATUS: STOPPED", text_color="#ff1a1a")
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self.textbox.insert("end", "[SYSTEM] Packet capturing stopped.\n")

    def export_logs(self):
        if not self.captured_packets:
            self.textbox.insert("end", "[WARNING] No packets to export yet!\n")
            return
        
        filename = f"netspectre_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        filepath = os.path.join(os.getcwd(), filename)
        
        try:
            with open(filepath, "w") as f:
                f.writelines(self.captured_packets)
            self.textbox.insert("end", f"[SUCCESS] Logs exported to: {filepath}\n")
        except Exception as e:
            self.textbox.insert("end", f"[ERROR] Failed to export logs: {str(e)}\n")

if __name__ == "__main__":
    app = NetSpectreApp()
    app.mainloop()
