import csv
import os
import queue
import re
import sys
import threading
import winsound
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import shutil  # Used to extract precise drive byte allocations

if os.name == 'nt':
    import win32com.client
    import pythoncom

# Advanced Hardware Lookups (Known Vendor ID Matrix)
KNOWN_VENDORS = {
    "046D": "Logitech", "045E": "Microsoft", "17EF": "Lenovo", "413C": "Dell",
    "03F0": "HP Inc.", "093A": "Pixart Imaging", "04F2": "Chicony Electronics",
    "1532": "Razer", "05AC": "Apple Inc.", "1b1c": "Corsair",
    "1991": "Kingston", "0781": "SanDisk", "058F": "Alcor Micro",
    "1FC9": "NXP Semiconductors (Possible Rubber Ducky Developer Board)"
}

class USBEvent:
    def __init__(self, timestamp, action, name, device_id):
        self.timestamp = timestamp
        self.action = action  
        self.name = name
        self.device_id = device_id
        self.vid, self.pid = self.parse_vid_pid(device_id)
        self.vendor_name = KNOWN_VENDORS.get(self.vid, "Unknown Vendor")
        self.device_type = self.classify_device(device_id, name)
        
        # New Feature: Storage metrics configuration
        self.storage_size = "N/A"
        if self.action == "CONNECTED" and self.device_type == "Mass Storage Drive":
            self.storage_size = self.detect_drive_capacity()

        # Threat evaluation fields
        self.risk_score = 0
        self.risk_level = "LOW"
        self.risk_factors = []
        self.calculate_heuristics()

    @staticmethod
    def parse_vid_pid(device_id):
        vid_match = re.search(r'VID_([0-9A-Fa-f]{4})', device_id)
        pid_match = re.search(r'PID_([0-9A-Fa-f]{4})', device_id)
        vid = vid_match.group(1).upper() if vid_match else "----"
        pid = pid_match.group(1).upper() if pid_match else "----"
        return vid, pid

    @staticmethod
    def classify_device(device_id, name):
        dev_id_upper = device_id.upper()
        name_upper = name.upper()
        
        if "STOR" in dev_id_upper or "PROD_USB_DISK" in dev_id_upper or "VOLUME" in dev_id_upper:
            return "Mass Storage Drive"
        elif "HID" in dev_id_upper or "KEYBOARD" in name_upper or "MOUSE" in name_upper:
            return "Human Interface Device (HID)"
        elif "AUDIO" in dev_id_upper or "HEADSET" in name_upper or "MICROPHONE" in name_upper:
            return "Audio Peripheral"
        elif "WLAN" in dev_id_upper or "NET" in dev_id_upper or "BTH" in dev_id_upper:
            return "Network/Wireless Adapter"
        return "General USB Device"

    def detect_drive_capacity(self):
        """Scans logical system mounts to pair WMI allocations with drive storage footprints."""
        try:
            # Query active logical drives mapped to the operating system
            for drive_letter in re.findall(r'[A-Z]:', os.popen('wmic logicaldisk get name').read()):
                try:
                    # Filter for removable disk architecture profiles
                    drive_type = os.popen(f'wmic logicaldisk where name="{drive_letter}" get drivetype').read()
                    if "2" in drive_type:  # DriveType 2 == Removable Storage
                        total, used, free = shutil.disk_usage(drive_letter)
                        # Convert bytes allocation into human-readable Gigabytes string
                        gb_size = total / (1024 ** 3)
                        free_gb = free / (1024 ** 3)
                        return f"{gb_size:.1f} GB ({free_gb:.1f} GB Free)"
                except Exception:
                    continue
        except Exception:
            pass
        return "Detected Storage"

    def calculate_heuristics(self):
        if self.action == "DISCONNECTED":
            self.risk_score = 0
            self.risk_level = "CLEARED"
            return

        if self.vendor_name == "Unknown Vendor":
            self.risk_score += 30
            self.risk_factors.append("Unknown Vendor Signature")
        
        if self.device_type == "Human Interface Device (HID)":
            self.risk_score += 20
            self.risk_factors.append("Emulates Core Input System (HID)")

        name_lower = self.name.lower()
        if "ducky" in name_lower or "injector" in name_lower or self.vid == "1FC9":
            self.risk_score += 45
            self.risk_factors.append("Matches Known Exploit Hardware Profiles")

        self.risk_score = min(self.risk_score, 100)

        if self.risk_score >= 70: self.risk_level = "HIGH RISK"
        elif self.risk_score >= 40: self.risk_level = "MEDIUM RISK"
        else: self.risk_level = "LOW RISK"


class USBHardwareObserver:
    def __init__(self, event_queue):
        self.queue = event_queue
        self._running = False
        self.recent_events_cache = {}

    def start(self):
        self._running = True
        threading.Thread(target=self._observe_loop, daemon=True).start()

    def stop(self):
        self._running = False

    def _observe_loop(self):
        pythoncom.CoInitialize()
        try:
            obj_wmi = win32com.client.Dispatch("WbemScripting.SWbemLocator").ConnectServer(".", "root\\cimv2")
            watcher = obj_wmi.ExecNotificationQuery(
                "SELECT * FROM __InstanceOperationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_PnPEntity'"
            )
            
            while self._running:
                try:
                    event = watcher.NextEvent(500)
                    if event is None: continue

                    event_type = event.Path_.Class
                    target = event.TargetInstance
                    device_id = str(target.PNPDeviceID)
                    description = str(target.Description or "")

                    if "USB" in device_id or "USB" in description:
                        action = ""
                        if event_type == "__InstanceCreationEvent": action = "CONNECTED"
                        elif event_type == "__InstanceDeletionEvent": action = "DISCONNECTED"

                        if action:
                            current_time = datetime.now()
                            self.recent_events_cache = {
                                k: v for k, v in self.recent_events_cache.items() 
                                if (current_time - v['time']).total_seconds() < 3.0
                            }

                            cache_key = f"{device_id}_{action}"
                            if cache_key in self.recent_events_cache: continue
                            self.recent_events_cache[cache_key] = {'time': current_time}

                            usb_evt = USBEvent(
                                timestamp=current_time.strftime('%Y-%m-%d %H:%M:%S'),
                                action=action,
                                name=target.Name or target.Description or "Unknown Device",
                                device_id=device_id
                            )
                            self.queue.put(usb_evt)
                except Exception:
                    continue
        finally:
            pythoncom.CoUninitialize()


class UltimateUSBMonitorGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("USB Mitra Pro — Forensics Device Intelligence Terminal")
        self.root.geometry("1300x700")
        self.root.configure(bg="#08080a")

        self.log_file = "USB_Mitra_Pro_Forensics.csv"
        self.whitelist_file = "usb_whitelist.txt"
        
        self.event_queue = queue.Queue()
        self.observer = USBHardwareObserver(self.event_queue)
        self.whitelist = self.load_whitelist()

        self.connect_count = 0
        self.disconnect_count = 0
        self.high_risk_alerts = 0
        
        self.all_logs_cache = []
        
        self.setup_database()
        self.apply_styles()
        self.build_interface()
        self.load_historical_logs()
        
        self.root.after(100, self.process_incoming_events)

    def apply_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        
        self.c_bg = "#08080a"
        self.c_card = "#111115"
        self.c_text = "#f4f4f5"
        self.c_muted = "#71717a"
        
        style.configure(".", background=self.c_bg, foreground=self.c_text, font=("Segoe UI", 10))
        style.configure("TFrame", background=self.c_bg)
        style.configure("TLabel", background=self.c_bg, foreground=self.c_text)
        style.configure("Card.TFrame", background=self.c_card, relief="flat")
        
        style.configure("Start.TButton", background="#059669", foreground="#ffffff", font=("Segoe UI", 10, "bold"), borderwidth=0, padding=8)
        style.map("Start.TButton", background=[("active", "#047857")])
        style.configure("Stop.TButton", background="#dc2626", foreground="#ffffff", font=("Segoe UI", 10, "bold"), borderwidth=0, padding=8)
        style.map("Stop.TButton", background=[("active", "#b91c1c")])
        style.configure("Action.TButton", background="#27272a", foreground="#ffffff", font=("Segoe UI", 10), borderwidth=0, padding=6)
        
        style.configure("Treeview", background=self.c_card, fieldbackground=self.c_card, foreground="#e4e4e7", rowheight=34, borderwidth=0)
        style.configure("Treeview.Heading", background="#1e1e24", foreground=self.c_text, relief="flat", padding=10, font=("Segoe UI", 10, "bold"))
        style.map("Treeview", background=[("selected", "#0284c7")], foreground=[("selected", "#ffffff")])
        
        self.root.tk.call("set", "::tk::DeviceBuiltins", "")

    def build_interface(self):
        control_card = ttk.Frame(self.root, style="Card.TFrame", padding=15)
        control_card.pack(fill=tk.X, padx=20, pady=12)

        title_frame = tk.Frame(control_card, bg=self.c_card)
        title_frame.pack(side=tk.LEFT, fill=tk.Y)
        
        tk.Label(title_frame, text="USB Mitra Status:", font=("Segoe UI", 9, "bold"), fg=self.c_muted, bg=self.c_card).pack(anchor=tk.W)
        self.lbl_status_badge = tk.Label(title_frame, text="● DEFENSE SHIELD OFFLINE", font=("Segoe UI", 12, "bold"), fg="#dc2626", bg=self.c_card)
        self.lbl_status_badge.pack(anchor=tk.W, pady=2)

        self.stat_box = tk.Label(control_card, text="Matrix Logs -> Connections: 0 | Disconnections: 0 | Threat Alerts: 0", 
                                 font=("Segoe UI Consolas", 10, "bold"), fg="#38bdf8", bg="#1e1e24", padx=15, pady=8)
        self.stat_box.pack(side=tk.LEFT, padx=25)

        self.btn_toggle = ttk.Button(control_card, text="▶ Activate Forensic Shield", style="Start.TButton", command=self.toggle_engine)
        self.btn_toggle.pack(side=tk.RIGHT, padx=5)

        search_frame = ttk.Frame(self.root, style="Card.TFrame", padding=10)
        search_frame.pack(fill=tk.X, padx=20, pady=5)
        
        tk.Label(search_frame, text="🔍 Intelligence Search Query:", font=("Segoe UI", 10, "bold"), bg=self.c_card).pack(side=tk.LEFT, padx=5)
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *args: self.filter_treeview())
        
        self.search_entry = tk.Entry(search_frame, textvariable=self.search_var, bg="#1e1e24", fg=self.c_text, 
                                     insertbackground=self.c_text, relief="flat", font=("Segoe UI", 10), width=65)
        self.search_entry.pack(side=tk.LEFT, padx=10, ipady=4)

        table_container = ttk.Frame(self.root, padding=20)
        table_container.pack(fill=tk.BOTH, expand=True)

        # Added storage column here
        columns = ("timestamp", "action", "classification", "storage_size", "vid_pid", "vendor", "name", "risk", "score")
        self.tree = ttk.Treeview(table_container, columns=columns, show="headings", style="Treeview")
        
        self.tree.heading("timestamp", text="Forensic Timestamp")
        self.tree.heading("action", text="Action Type")
        self.tree.heading("classification", text="Class System")
        self.tree.heading("storage_size", text="Storage Volume Capacity")
        self.tree.heading("vid_pid", text="VID/PID")
        self.tree.heading("vendor", text="Manufacturer")
        self.tree.heading("name", text="Hardware Name Descriptor")
        self.tree.heading("risk", text="Risk Evaluation")
        self.tree.heading("score", text="Score Factor")

        self.tree.column("timestamp", width=140, anchor=tk.CENTER)
        self.tree.column("action", width=100, anchor=tk.CENTER)
        self.tree.column("classification", width=160, anchor=tk.W)
        self.tree.column("storage_size", width=140, anchor=tk.CENTER) # Width block
        self.tree.column("vid_pid", width=100, anchor=tk.CENTER)
        self.tree.column("vendor", width=120, anchor=tk.W)
        self.tree.column("name", width=220, anchor=tk.W)
        self.tree.column("risk", width=110, anchor=tk.CENTER)
        self.tree.column("score", width=80, anchor=tk.CENTER)

        self.tree.tag_configure('CONNECTED_LOW', background='#022c22', foreground='#10b981')
        self.tree.tag_configure('CONNECTED_MEDIUM', background='#7c2d12', foreground='#fb923c')
        self.tree.tag_configure('CONNECTED_HIGH', background='#450a0a', foreground='#f87171')
        self.tree.tag_configure('DISCONNECTED', background='#1c1917', foreground='#a8a29e')
        self.tree.tag_configure('SPACER', background='#08080a')

        self.tree.bind("<Button-3>", self.show_context_menu)

        scroll = ttk.Scrollbar(table_container, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        footer_frame = ttk.Frame(self.root, padding=12)
        footer_frame.pack(fill=tk.X, padx=20, pady=10)

        self.lbl_system_feed = ttk.Label(footer_frame, text="Heuristic protection engine online. Target logs mapping ready.", font=("Segoe UI", 9, "italic"), foreground=self.c_muted)
        self.lbl_system_feed.pack(side=tk.LEFT)

        self.btn_export = ttk.Button(footer_frame, text="📊 Compile Forensic Audit Log", style="Action.TButton", command=self.compile_report)
        self.btn_export.pack(side=tk.RIGHT)

    def setup_database(self):
        if not os.path.exists(self.log_file):
            with open(self.log_file, "w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(["Timestamp", "Action", "Classification", "Storage Size", "VID", "PID", "Vendor", "Device Name", "Risk Level", "Risk Score", "Hardware ID"])

    def load_whitelist(self):
        if os.path.exists(self.whitelist_file):
            with open(self.whitelist_file, "r", encoding="utf-8") as f:
                return set(line.strip().upper() for line in f if line.strip())
        return set()

    def save_whitelist(self):
        with open(self.whitelist_file, "w", encoding="utf-8") as f:
            for item in self.whitelist: f.write(f"{item}\n")

    def load_historical_logs(self):
        try:
            if os.path.exists(self.log_file):
                self.all_logs_cache.clear()
                self.high_risk_alerts = 0
                with open(self.log_file, "r", encoding="utf-8") as f:
                    reader = csv.reader(f)
                    next(reader, None)
                    
                    for row in reader:
                        if len(row) == 11:
                            ts, act, clss, size, vid, pid, vendor, name, risk, score, hw_id = row
                            self.all_logs_cache.append((ts, act, clss, size, f"{vid}/{pid}", vendor, name, risk, score))
                            
                            if act == "CONNECTED": 
                                self.connect_count += 1
                                if risk == "HIGH RISK": self.high_risk_alerts += 1
                            else: 
                                self.disconnect_count += 1
                                
                self.filter_treeview()
                self.update_metrics_box()
        except Exception as e:
            print(f"Historical trace loading error: {e}")

    def filter_treeview(self):
        for item in self.tree.get_children(): self.tree.delete(item)
        search_query = self.search_var.get().strip().lower()
        last_action = None
        
        for row in self.all_logs_cache:
            ts, act, clss, size, vid_pid, vendor, name, risk, score = row
            
            if any(search_query in str(field).lower() for field in row):
                if last_action and last_action != act:
                    self.tree.insert("", 0, values=("", "", "", "", "", "", "", "", ""), tags=('SPACER',))
                
                if act == "DISCONNECTED":
                    tag_class = 'DISCONNECTED'
                else:
                    if risk == "HIGH RISK": tag_class = 'CONNECTED_HIGH'
                    elif risk == "MEDIUM RISK": tag_class = 'CONNECTED_MEDIUM'
                    else: tag_class = 'CONNECTED_LOW'

                self.tree.insert("", 0, values=(ts, act, clss, size, vid_pid, vendor, name, risk, f"{score}/100"), tags=(tag_class,))
                last_action = act

    def toggle_engine(self):
        if not self.observer._running:
            if os.name != 'nt':
                messagebox.showerror("OS Engine Limitation", "Windows configurations track system hooks optimally.")
                return
            self.observer.start()
            self.btn_toggle.config(text="■ Deactivate Forensic Shield", style="Stop.TButton")
            self.lbl_status_badge.config(text="● FORENSIC SHIELD LIVE", fg="#10b981")
        else:
            self.observer.stop()
            self.btn_toggle.config(text="▶ Activate Forensic Shield", style="Start.TButton")
            self.lbl_status_badge.config(text="● DEFENSE SHIELD OFFLINE", fg="#dc2626")

    def process_incoming_events(self):
        while not self.event_queue.empty():
            try:
                evt = self.event_queue.get_nowait()
                self.commit_to_disk(evt)
                
                if evt.action == "CONNECTED":
                    self.connect_count += 1
                    if evt.risk_level == "HIGH RISK":
                        self.high_risk_alerts += 1
                        for _ in range(3): self.root.after(0, lambda: os.system('echo \a'))
                    else:
                        self.root.after(0, lambda: os.system('echo \a'))
                else:
                    self.disconnect_count += 1

                new_row = (evt.timestamp, evt.action, evt.device_type, evt.storage_size, f"{evt.vid}/{evt.pid}", evt.vendor_name, evt.name, evt.risk_level, evt.risk_score)
                self.all_logs_cache.append(new_row)
                
                self.filter_treeview()
                self.update_metrics_box()
                self.lbl_system_feed.config(text=f"Last Scan Profile: {evt.name} [Size: {evt.storage_size}]")
            except queue.Empty:
                break
        self.root.after(100, self.process_incoming_events)

    def commit_to_disk(self, evt):
        try:
            with open(self.log_file, "a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow([evt.timestamp, evt.action, evt.device_type, evt.storage_size, evt.vid, evt.pid, evt.vendor_name, evt.name, evt.risk_level, evt.risk_score, evt.device_id])
        except Exception as e:
            print(f"Database entry sync failure: {e}")

    def update_metrics_box(self):
        self.stat_box.config(
            text=f"Telemetry Status -> Connections: {self.connect_count} | Disconnections: {self.disconnect_count} | Threat Alerts: {self.high_risk_alerts}"
        )
        if self.high_risk_alerts > 0:
            self.stat_box.config(fg="#ef4444", bg="#2d0f14")
        else:
            self.stat_box.config(fg="#10b981", bg="#1e1e24")

    def show_context_menu(self, event):
        row_id = self.tree.identify_row(event.y)
        if not row_id: return
        
        self.tree.selection_set(row_id)
        row_values = self.tree.item(row_id, 'values')
        if not row_values or row_values[0] == "": return

        matched_hw_id = None
        try:
            with open(self.log_file, "r", encoding="utf-8") as f:
                reader = csv.reader(f)
                for r in reader:
                    if len(r) == 11 and r[0] == row_values[0] and r[7] == row_values[6]:
                        matched_hw_id = r[10]
                        break
        except Exception: return

        if not matched_hw_id: return

        context_menu = tk.Menu(self.root, tearoff=0, bg="#1e1e24", fg="#ffffff", activebackground="#0284c7")
        if matched_hw_id.upper() in self.whitelist:
            context_menu.add_command(label="❌ Revoke Trusted Exception Rules", command=lambda: self.modify_whitelist_action(matched_hw_id, remove=True))
        else:
            context_menu.add_command(label="🛡️ Whitelist Device Profile Vector", command=lambda: self.modify_whitelist_action(matched_hw_id, remove=False))
        context_menu.post(event.x_root, event.y_root)

    def modify_whitelist_action(self, hw_id, remove=False):
        if remove: self.whitelist.discard(hw_id.upper())
        else: self.whitelist.add(hw_id.upper())
        self.save_whitelist()
        self.connect_count = 0
        self.disconnect_count = 0
        self.load_historical_logs()

    def compile_report(self):
        if not os.path.exists(self.log_file): return
        target_path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text Security Audit", "*.txt")])
        if not target_path: return

        try:
            with open(self.log_file, "r", encoding="utf-8") as src, open(target_path, "w", encoding="utf-8") as out:
                reader = csv.reader(src)
                next(reader, None)
                out.write("="*100 + "\n")
                out.write(f"               ADVANCED ENDPOINT PERIPHERAL SECURITY HEURISTIC AUDIT MANIFEST\n")
                out.write(f"               Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                out.write("="*100 + "\n\n")
                
                for r in reader:
                    out.write(f"[{r[0]}] Event: {r[1]:<12} | Risk Matrix: {r[8]} ({r[9]}/100)\n")
                    out.write(f"Classification: {r[2]} | Storage Allocation Capacity: {r[3]}\n")
                    out.write(f"Hardware Signature: VID:{r[4]} PID:{r[5]} ({r[6]})\n")
                    out.write(f"Device Name: {r[7]}\n")
                    out.write("-" * 100 + "\n")
            messagebox.showinfo("Export Perfect", "Forensic heuristic manifest compiled successfully.")
        except Exception as e:
            messagebox.showerror("Error Writing Document File", str(e))


if __name__ == "__main__":
    root = tk.Tk()
    app = UltimateUSBMonitorGUI(root)
    root.mainloop()
