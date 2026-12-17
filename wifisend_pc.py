import os
import re
import sys
import json
import time
import base64
import socket
import struct
import random
import threading
import subprocess
from datetime import datetime
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    HAS_DND = True
except Exception:
    HAS_DND = False

APP_VERSION = "1.3"
UDP_PORT = 45678
TCP_PORT = 45679
MCAST_GRP = "239.255.255.250"
CHUNK_SIZE = 65536


def resource_path(relative_path):
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)


def apply_windows_network_profiles(allow_private: bool, allow_public: bool, interactive: bool = False):
    """Applies Windows NetworkCategory (Private/Public) and Firewall rules with UAC elevation if needed."""
    if sys.platform != "win32":
        return

    exe_path = sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__)

    profiles = []
    if allow_private:
        profiles.append("private")
    if allow_public:
        profiles.append("public")

    if not profiles:
        ps_cmd = (
            'netsh advfirewall firewall delete rule name="WifiSend_In" >$null 2>&1; '
            'netsh advfirewall firewall delete rule name="WifiSend_Out" >$null 2>&1;'
        )
    else:
        profile_str = ",".join(profiles)
        set_net_cat = ""
        if allow_private and not allow_public:
            set_net_cat = 'Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue; '
        elif allow_public and not allow_private:
            set_net_cat = 'Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Public -ErrorAction SilentlyContinue; '

        ps_cmd = (
            f'{set_net_cat}'
            f'netsh advfirewall firewall delete rule name="WifiSend_In" >$null 2>&1; '
            f'netsh advfirewall firewall delete rule name="WifiSend_Out" >$null 2>&1; '
            f'netsh advfirewall firewall add rule name="WifiSend_In" dir=in action=allow program="{exe_path}" enable=yes profile={profile_str}; '
            f'netsh advfirewall firewall add rule name="WifiSend_Out" dir=out action=allow program="{exe_path}" enable=yes profile={profile_str};'
        )

    try:
        encoded = base64.b64encode(ps_cmd.encode("utf-16le")).decode("ascii")
        res = subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
            capture_output=True, text=True
        )
        if res.returncode != 0 and interactive:
            elevate_cmd = (
                f'Start-Process powershell -Verb RunAs -WindowStyle Hidden '
                f'-ArgumentList "-NoProfile -WindowStyle Hidden -EncodedCommand {encoded}"'
            )
            subprocess.Popen(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", elevate_cmd],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
    except Exception:
        pass


def get_all_local_ipv4s():
    """Finds all active IPv4 addresses across RJ45, USB Wi-Fi dongles, and hotspots."""
    ips = set()
    try:
        hostname = socket.gethostname()
        for ip in socket.gethostbyname_ex(hostname)[2]:
            if not ip.startswith("127.") and not ip.startswith("169.254."):
                ips.add(ip)
    except Exception:
        pass

    if sys.platform == "win32":
        try:
            out = subprocess.check_output("ipconfig", shell=True, text=True, errors="ignore")
            for match in re.findall(r"IPv4 Address[.\s]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out):
                if not match.startswith("127.") and not match.startswith("169.254."):
                    ips.add(match)
        except Exception:
            pass

    for probe_ip in ("8.8.8.8", "192.168.1.1", "192.168.0.1", "192.168.43.1", "192.168.137.1"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((probe_ip, 80))
            ip = s.getsockname()[0]
            s.close()
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                ips.add(ip)
        except Exception:
            pass

    return list(ips)


def get_all_broadcast_targets():
    targets = {
        "255.255.255.255",
        MCAST_GRP,
        "192.168.43.1", "192.168.43.255",
        "192.168.137.1", "192.168.137.255",
        "192.168.1.255", "192.168.0.255"
    }
    for ip in get_all_local_ipv4s():
        parts = ip.split(".")
        if len(parts) == 4:
            targets.add(f"{parts[0]}.{parts[1]}.{parts[2]}.255")
            targets.add(f"{parts[0]}.{parts[1]}.{parts[2]}.1")
    return list(targets)


class DataStream:
    """4-byte length-prefixed standard UTF-8 binary stream wrapper."""
    def __init__(self, sock: socket.socket):
        self.sock = sock

    def read_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Socket closed prematurely")
            buf.extend(chunk)
        return bytes(buf)

    def read_utf(self) -> str:
        length = struct.unpack(">i", self.read_exact(4))[0]
        if length < 0 or length > 10_000_000:
            raise ValueError(f"Invalid string length: {length}")
        raw = self.read_exact(length)
        return raw.decode("utf-8", errors="replace")

    def write_utf(self, text: str):
        data = text.encode("utf-8")
        self.sock.sendall(struct.pack(">i", len(data)) + data)

    def read_int(self) -> int:
        return struct.unpack(">i", self.read_exact(4))[0]

    def write_int(self, val: int):
        self.sock.sendall(struct.pack(">i", val))

    def read_long(self) -> int:
        return struct.unpack(">q", self.read_exact(8))[0]

    def write_long(self, val: int):
        self.sock.sendall(struct.pack(">q", val))


def sanitize_filename(name: str) -> str:
    invalid_chars = '<>:"/\\|?*'
    cleaned = "".join("_" if c in invalid_chars or ord(c) < 32 else c for c in name).strip()
    return cleaned if cleaned else f"file_{int(time.time())}"


class WifiSendPCApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("WifiSend")
        self.root.geometry("680x580")
        self.root.minsize(600, 520)

        self.ico_file = resource_path("app_icon.ico")
        self.png_file = resource_path("app_icon.png")
        self._icon_img = None
        if os.path.exists(self.png_file):
            try:
                self._icon_img = tk.PhotoImage(file=self.png_file)
            except Exception:
                pass

        self.apply_window_icon(self.root)

        self.app_data_dir = os.path.join(os.path.expanduser("~"), ".wifisend_pc")
        os.makedirs(self.app_data_dir, exist_ok=True)
        self.config_path = os.path.join(self.app_data_dir, "config.json")
        self.history_path = os.path.join(self.app_data_dir, "history.json")

        default_recv = os.path.join(os.path.expanduser("~"), "Downloads", "WifiSend Received")
        self.config = self.load_json(self.config_path, {
            "receive_folder": default_recv,
            "night_mode": False,
            "allow_private": True,
            "allow_public": True
        })
        os.makedirs(self.config["receive_folder"], exist_ok=True)

        threading.Thread(
            target=apply_windows_network_profiles,
            args=(self.config.get("allow_private", True), self.config.get("allow_public", True), False),
            daemon=True
        ).start()

        self.mode = "NONE"
        self.is_paired = False
        self.is_transferring = False
        self.cancel_flag = False
        self.peer_ip = None
        self.current_code = ""
        self.udp_socks = []
        self.tcp_server = None
        self.stop_threads = False
        self.active_items = []
        self.item_widgets = {}

        self.sky_blue = "#03A9F4"
        self.sky_blue_hover = "#0288D1"
        self.danger_red = "#D32F2F"

        self.build_ui()
        self.setup_drag_and_drop()
        self.apply_theme()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def setup_drag_and_drop(self):
        """Enables Drag & Drop of files anywhere onto the main WifiSend window."""
        if not HAS_DND:
            return
        try:
            for target in (self.root, self.main_frame, self.list_container, self.canvas):
                target.drop_target_register(DND_FILES)
                target.dnd_bind("<<Drop>>", self.on_files_dropped)
        except Exception:
            pass

    def on_files_dropped(self, event):
        if not event.data:
            return
        try:
            raw_paths = self.root.tk.splitlist(event.data)
        except Exception:
            raw_paths = [event.data]

        valid_files = [p for p in raw_paths if os.path.isfile(p)]
        if not valid_files:
            return

        if self.mode != "SEND":
            self.mode = "SEND"
            self.refresh_panels()

        self.active_items = [x for x in self.active_items if x["status"] in ("Pending", "Transferring")]
        for p in valid_files:
            self.active_items.append({
                "id": f"{time.time_ns()}_{random.randint(100, 999)}",
                "path": p,
                "name": os.path.basename(p),
                "size": os.path.getsize(p),
                "progress": 0,
                "status": "Pending",
                "is_received": False
            })
        self.rebuild_file_list()

    def apply_window_icon(self, win):
        if os.path.exists(self.ico_file):
            try:
                win.iconbitmap(self.ico_file)
            except Exception:
                pass
        if self._icon_img is not None:
            try:
                win.iconphoto(False, self._icon_img)
            except Exception:
                pass

    def load_json(self, path, default):
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(default, dict) and isinstance(loaded, dict):
                        default.update(loaded)
                        return default
                    return loaded
            except Exception:
                pass
        return default

    def save_json(self, path, data):
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        except Exception:
            pass

    def build_ui(self):
        self.main_frame = tk.Frame(self.root, padx=20, pady=15)
        self.main_frame.pack(fill="both", expand=True)

        self.lbl_title = tk.Label(
            self.main_frame, text="WifiSend",
            font=("Segoe UI", 22, "bold"), fg=self.sky_blue
        )
        self.lbl_title.pack(pady=(0, 12))

        nav_frame = tk.Frame(self.main_frame)
        nav_frame.pack(fill="x", pady=(0, 12))
        self.nav_frame = nav_frame

        self.btn_send = tk.Button(
            nav_frame, text="Send", font=("Segoe UI", 11, "bold"),
            bg=self.sky_blue, fg="white", activebackground=self.sky_blue_hover,
            activeforeground="white", relief="flat", height=2, cursor="hand2",
            command=self.switch_to_send
        )
        self.btn_send.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self.btn_receive = tk.Button(
            nav_frame, text="Receive", font=("Segoe UI", 11, "bold"),
            bg=self.sky_blue, fg="white", activebackground=self.sky_blue_hover,
            activeforeground="white", relief="flat", height=2, cursor="hand2",
            command=self.switch_to_receive
        )
        self.btn_receive.pack(side="left", fill="x", expand=True, padx=3)

        self.btn_setting = tk.Button(
            nav_frame, text="Setting", font=("Segoe UI", 11, "bold"),
            bg=self.sky_blue, fg="white", activebackground=self.sky_blue_hover,
            activeforeground="white", relief="flat", height=2, cursor="hand2",
            command=self.open_settings
        )
        self.btn_setting.pack(side="left", fill="x", expand=True, padx=(6, 0))

        self.net_err_frame = tk.Frame(self.main_frame)
        self.lbl_net_err = tk.Label(
            self.net_err_frame,
            text="Two Devices Not Connected Properly.",
            font=("Segoe UI", 12, "bold"), fg=self.danger_red
        )
        self.lbl_net_err.pack(pady=(15, 6))

        self.btn_help = tk.Button(
            self.net_err_frame, text="Help", font=("Segoe UI", 11, "bold"),
            fg=self.sky_blue, relief="flat", bd=0, cursor="hand2",
            command=self.show_help
        )
        self.btn_help.pack()

        self.receive_frame = tk.Frame(self.main_frame)
        self.lbl_code_hint = tk.Label(
            self.receive_frame, text="Your 6-Digit Pairing Code",
            font=("Segoe UI", 10)
        )
        self.lbl_code_hint.pack()

        self.lbl_code = tk.Label(
            self.receive_frame, text="000000",
            font=("Segoe UI", 28, "bold"), fg=self.sky_blue
        )
        self.lbl_code.pack(pady=4)

        recv_btn_row = tk.Frame(self.receive_frame)
        recv_btn_row.pack(pady=4)
        self.recv_btn_row = recv_btn_row

        self.btn_new_code = tk.Button(
            recv_btn_row, text="New code", font=("Segoe UI", 10, "bold"),
            bg=self.sky_blue, fg="white", relief="flat", padx=14, pady=6,
            cursor="hand2", command=self.generate_and_start_receiver
        )
        self.btn_new_code.pack(side="left", padx=6)

        self.btn_history = tk.Button(
            recv_btn_row, text="Transfer History", font=("Segoe UI", 10, "bold"),
            bg=self.sky_blue, fg="white", relief="flat", padx=14, pady=6,
            cursor="hand2", command=self.open_history
        )
        self.btn_history.pack(side="left", padx=6)

        self.send_frame = tk.Frame(self.main_frame)
        pair_row = tk.Frame(self.send_frame)
        pair_row.pack(pady=4)
        self.pair_row = pair_row

        self.entry_code = tk.Entry(
            pair_row, font=("Segoe UI", 13), width=16, justify="center"
        )
        self.entry_code.pack(side="left", ipady=4, padx=(0, 8))

        self.btn_connect = tk.Button(
            pair_row, text="Connect", font=("Segoe UI", 10, "bold"),
            bg=self.sky_blue, fg="white", relief="flat", padx=16, pady=6,
            cursor="hand2", command=self.connect_to_receiver
        )
        self.btn_connect.pack(side="left")

        self.transfer_ctrl_row = tk.Frame(self.send_frame)
        self.btn_select_files = tk.Button(
            self.transfer_ctrl_row, text="Select Files", font=("Segoe UI", 10, "bold"),
            bg=self.sky_blue, fg="white", relief="flat", padx=14, pady=6,
            cursor="hand2", command=self.select_files
        )
        self.btn_select_files.pack(side="left", padx=6)

        self.btn_start_transfer = tk.Button(
            self.transfer_ctrl_row, text="Start Transferring", font=("Segoe UI", 10, "bold"),
            bg=self.sky_blue, fg="white", relief="flat", padx=14, pady=6,
            cursor="hand2", command=self.toggle_transfer
        )
        self.btn_start_transfer.pack(side="left", padx=6)

        self.lbl_dnd_hint = tk.Label(
            self.main_frame,
            text="Drag & Drop files here to send",
            font=("Segoe UI", 9),
            fg="#888888"
        )
        self.lbl_dnd_hint.pack(pady=(4, 0))

        self.list_container = tk.Frame(self.main_frame)
        self.list_container.pack(fill="both", expand=True, pady=(6, 8))

        self.canvas = tk.Canvas(self.list_container, highlightthickness=0)
        self.scrollbar = ttk.Scrollbar(self.list_container, orient="vertical", command=self.canvas.yview)
        self.scrollable_list = tk.Frame(self.canvas)

        self.scrollable_list.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        )
        self.canvas_window = self.canvas.create_window((0, 0), window=self.scrollable_list, anchor="nw")
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfig(self.canvas_window, width=e.width))
        self.canvas.configure(yscrollcommand=self.scrollbar.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")

        self.lbl_footer = tk.Label(
            self.main_frame, text="Build by PEERLESS",
            font=("Segoe UI", 10, "bold"), fg="#666666"
        )
        self.lbl_footer.pack(side="bottom", pady=(4, 0))

    def apply_theme(self):
        night = self.config.get("night_mode", False)
        bg = "#121212" if night else "#FFFFFF"
        fg = "#FFFFFF" if night else "#000000"
        entry_bg = "#1E1E1E" if night else "#F5F9FC"

        for w in [
            self.root, self.main_frame, self.nav_frame, self.net_err_frame,
            self.receive_frame, self.recv_btn_row, self.send_frame, self.pair_row,
            self.transfer_ctrl_row, self.list_container, self.canvas, self.scrollable_list
        ]:
            w.configure(bg=bg)

        self.lbl_title.configure(bg=bg)
        self.lbl_net_err.configure(bg=bg)
        self.btn_help.configure(bg=bg, activebackground=bg)
        self.lbl_code_hint.configure(bg=bg, fg=fg)
        self.lbl_code.configure(bg=bg)
        self.lbl_dnd_hint.configure(bg=bg)
        self.lbl_footer.configure(bg=bg)
        self.entry_code.configure(bg=entry_bg, fg=fg, insertbackground=fg)
        self.rebuild_file_list()

    def is_network_ready(self) -> bool:
        return len(get_all_local_ipv4s()) > 0

    def reset_for_mode_switch(self):
        self.stop_threads = True
        self.cancel_flag = True
        self.is_paired = False
        self.is_transferring = False
        self.peer_ip = None
        for s in self.udp_socks:
            try:
                s.close()
            except Exception:
                pass
        self.udp_socks.clear()
        if self.tcp_server:
            try:
                self.tcp_server.close()
            except Exception:
                pass
            self.tcp_server = None

        self.active_items = [x for x in self.active_items if x["status"] in ("Pending", "Transferring")]
        self.rebuild_file_list()
        self.update_controls_ui()

    def switch_to_send(self):
        if self.mode != "SEND":
            self.reset_for_mode_switch()
            self.entry_code.delete(0, tk.END)
        self.mode = "SEND"
        self.refresh_panels()

    def switch_to_receive(self):
        if self.mode != "RECEIVE":
            self.reset_for_mode_switch()
        self.mode = "RECEIVE"
        self.refresh_panels()
        if self.is_network_ready():
            self.generate_and_start_receiver()

    def refresh_panels(self):
        self.net_err_frame.pack_forget()
        self.receive_frame.pack_forget()
        self.send_frame.pack_forget()

        if self.mode == "NONE":
            return

        if not self.is_network_ready():
            self.net_err_frame.pack(fill="x", before=self.lbl_dnd_hint)
        else:
            if self.mode == "RECEIVE":
                self.receive_frame.pack(fill="x", before=self.lbl_dnd_hint)
            elif self.mode == "SEND":
                self.send_frame.pack(fill="x", before=self.lbl_dnd_hint)
        self.update_controls_ui()

    def update_controls_ui(self):
        if self.is_paired:
            self.btn_new_code.configure(state="disabled", bg="#81D4FA")
            self.transfer_ctrl_row.pack(pady=(8, 2))
        else:
            self.btn_new_code.configure(state="normal", bg=self.sky_blue)
            self.transfer_ctrl_row.pack_forget()

        self.btn_start_transfer.configure(
            text="Cancel Transferring" if self.is_transferring else "Start Transferring"
        )

    def show_help(self):
        messagebox.showinfo(
            "How to Connect Two Devices",
            "1. Connect both your PC (via Wi-Fi Dongle or RJ45 Cable) and Phone to the same Wi-Fi network (Private or Public).\n\n"
            "OR\n\n"
            "2. Turn on Mobile Hotspot on your phone and connect your PC to that Hotspot via Wi-Fi.\n\n"
            "Note: Bluetooth, Location, or Internet connection are not required.",
            parent=self.root
        )

    def generate_and_start_receiver(self):
        self.reset_for_mode_switch()
        self.stop_threads = False
        code = str(random.randint(100000, 999999))
        self.current_code = code
        self.lbl_code.configure(text=code)
        threading.Thread(target=self._receiver_worker, args=(code,), daemon=True).start()

    def _create_per_interface_udp_sockets(self, fixed_port: bool):
        socks = []
        bind_ips = ["0.0.0.0"] + get_all_local_ipv4s()
        for bip in dict.fromkeys(bind_ips):
            try:
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                udp.bind((bip, UDP_PORT if fixed_port else 0))
                if bip != "0.0.0.0":
                    try:
                        mreq = socket.inet_aton(MCAST_GRP) + socket.inet_aton(bip)
                        udp.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                    except Exception:
                        pass
                socks.append((bip, udp))
            except Exception:
                pass
        return socks

    def _send_on_all_sockets(self, socks, payload: bytes):
        targets = get_all_broadcast_targets()
        for bip, udp in socks:
            for target in targets:
                try:
                    udp.sendto(payload, (target, UDP_PORT))
                except Exception:
                    pass
            if bip != "0.0.0.0":
                try:
                    udp.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(bip))
                    udp.sendto(payload, (MCAST_GRP, UDP_PORT))
                except Exception:
                    pass

    def _receiver_beacon_loop(self, code: str):
        beacon_msg = f"BEACON:{code}".encode("utf-8")
        while not self.stop_threads and not self.is_paired:
            self._send_on_all_sockets(self.udp_socks, beacon_msg)
            time.sleep(0.85)

    def _udp_listen_worker(self, udp: socket.socket, code: str):
        while not self.stop_threads:
            try:
                data, addr = udp.recvfrom(1024)
                msg = data.decode("utf-8", errors="ignore").strip()
                if msg == f"PAIR:{code}":
                    self.peer_ip = addr[0]
                    udp.sendto(b"PAIRED_OK", addr)
                    if not self.is_paired:
                        self.is_paired = True
                        self.root.after(0, self.update_controls_ui)
                        self.root.after(0, lambda: messagebox.showinfo("WifiSend", "Success", parent=self.root))
                elif msg == f"PULL_TRANSFER:{code}":
                    self.peer_ip = addr[0]
                    threading.Thread(target=self._reverse_pull_from_sender, args=(addr[0],), daemon=True).start()
            except OSError:
                break

    def _receiver_worker(self, code: str):
        try:
            time.sleep(0.15)
            bound = self._create_per_interface_udp_sockets(fixed_port=True)
            if not bound:
                raise RuntimeError("No UDP socket bound")
            self.udp_socks = [s for _, s in bound]

            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind(("0.0.0.0", TCP_PORT))
            tcp.listen(5)
            self.tcp_server = tcp

            threading.Thread(target=self._tcp_accept_loop, args=(tcp,), daemon=True).start()
            for _, udp in bound:
                threading.Thread(target=self._udp_listen_worker, args=(udp, code), daemon=True).start()
            threading.Thread(target=self._receiver_beacon_loop, args=(code,), daemon=True).start()
        except Exception:
            if not self.stop_threads:
                self.root.after(0, lambda: messagebox.showerror("WifiSend", "Failed to start receiver port", parent=self.root))

    def _reverse_pull_from_sender(self, sender_ip: str):
        if self.is_transferring:
            return
        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.settimeout(15.0)
            client.connect((sender_ip, TCP_PORT))
            self._handle_incoming_batch(client)
        except Exception:
            pass

    def _tcp_accept_loop(self, tcp: socket.socket):
        while not self.stop_threads:
            try:
                client, addr = tcp.accept()
                if not self.is_paired:
                    self.peer_ip = addr[0]
                    self.is_paired = True
                    self.root.after(0, self.update_controls_ui)
                client.settimeout(60.0)
                threading.Thread(target=self._handle_incoming_batch, args=(client,), daemon=True).start()
            except OSError:
                break

    def _handle_incoming_batch(self, client: socket.socket):
        try:
            stream = DataStream(client)
            header = stream.read_utf()
            if header != "BATCH_REQUEST":
                client.close()
                return

            file_count = stream.read_int()
            total_size = stream.read_long()
            preview = stream.read_utf()

            decision_event = threading.Event()
            decision_holder = [False]

            def ask_user():
                size_mb = total_size / (1024 * 1024)
                ans = messagebox.askyesno(
                    "Incoming File Request",
                    f"Sender wants to send {file_count} file(s) ({size_mb:.2f} MB):\n\n"
                    f"{preview}\n\nDo you want to accept?",
                    parent=self.root
                )
                decision_holder[0] = ans
                decision_event.set()

            self.root.after(0, ask_user)
            decision_event.wait()

            if not decision_holder[0]:
                stream.write_utf("DECLINED")
                client.close()
                return

            self.active_items = [x for x in self.active_items if x["status"] in ("Pending", "Transferring")]
            self.root.after(0, self.rebuild_file_list)

            stream.write_utf("ACCEPTED")
            self.is_transferring = True
            self.root.after(0, self.update_controls_ui)

            recv_dir = self.config["receive_folder"]
            os.makedirs(recv_dir, exist_ok=True)

            for _ in range(file_count):
                raw_file_name = stream.read_utf()
                file_size = stream.read_long()
                safe_name = sanitize_filename(raw_file_name)

                out_path = os.path.join(recv_dir, safe_name)
                counter = 1
                while os.path.exists(out_path):
                    out_path = os.path.join(recv_dir, f"({counter})_{safe_name}")
                    counter += 1

                item_id = f"{time.time_ns()}_{random.randint(100, 999)}"
                item = {
                    "id": item_id,
                    "path": out_path,
                    "name": raw_file_name,
                    "size": file_size,
                    "progress": 0,
                    "status": "Transferring",
                    "is_received": True
                }
                self.active_items.append(item)

                ui_ready = threading.Event()
                def create_card():
                    self.rebuild_file_list()
                    ui_ready.set()
                self.root.after(0, create_card)
                ui_ready.wait(timeout=1.0)

                total_read = 0
                last_pct = -1
                try:
                    with open(out_path, "wb") as f:
                        while total_read < file_size:
                            to_read = min(CHUNK_SIZE, file_size - total_read)
                            chunk = stream.read_exact(to_read)
                            f.write(chunk)
                            total_read += len(chunk)
                            pct = int((total_read * 100) / file_size) if file_size > 0 else 100
                            if pct != last_pct:
                                last_pct = pct
                                item["progress"] = pct
                                self.root.after(0, lambda i=item: self.update_single_item_ui(i))

                    stream.write_utf("FILE_OK")
                    item["progress"] = 100
                    item["status"] = "Success"
                    self.add_history("Received - Success", raw_file_name)
                except Exception:
                    try:
                        stream.write_utf("FILE_ERR")
                    except Exception:
                        pass
                    item["status"] = "Failed"
                    self.add_history("Received - Failed", raw_file_name)
                self.root.after(0, lambda i=item: self.update_single_item_ui(i))
        except Exception:
            pass
        finally:
            self.is_transferring = False
            self.root.after(0, self.update_controls_ui)
            try:
                client.close()
            except Exception:
                pass

    def open_file_location(self, file_path: str):
        if not file_path:
            return
        abs_path = os.path.abspath(file_path)
        if sys.platform == "win32":
            if os.path.exists(abs_path):
                subprocess.Popen(["explorer", "/select,", abs_path])
            else:
                folder = os.path.dirname(abs_path)
                os.makedirs(folder, exist_ok=True)
                os.startfile(folder)
        else:
            folder = os.path.dirname(abs_path)
            subprocess.Popen(["xdg-open", folder])

    def connect_to_receiver(self):
        code = self.entry_code.get().strip()
        if len(code) != 6 or not code.isdigit():
            messagebox.showwarning("WifiSend", "Enter 6-digit code", parent=self.root)
            return
        self.reset_for_mode_switch()
        self.stop_threads = False
        threading.Thread(target=self._connect_worker, args=(code,), daemon=True).start()

    def _connect_worker(self, code: str):
        bound = self._create_per_interface_udp_sockets(fixed_port=True)
        if not bound:
            bound = self._create_per_interface_udp_sockets(fixed_port=False)
        self.udp_socks = [s for _, s in bound]

        msg = f"PAIR:{code}".encode("utf-8")
        found_holder = [None]
        found_event = threading.Event()

        def listen_reply(udp: socket.socket):
            udp.settimeout(0.5)
            while not found_event.is_set() and not self.stop_threads:
                try:
                    data, addr = udp.recvfrom(1024)
                    resp = data.decode("utf-8", errors="ignore").strip()
                    if resp == "PAIRED_OK" or resp == f"BEACON:{code}":
                        found_holder[0] = addr[0]
                        try:
                            udp.sendto(msg, (addr[0], UDP_PORT))
                        except Exception:
                            pass
                        found_event.set()
                        break
                except socket.timeout:
                    continue
                except Exception:
                    break

        for _, udp in bound:
            threading.Thread(target=listen_reply, args=(udp,), daemon=True).start()

        deadline = time.time() + 5.0
        while time.time() < deadline and not found_event.is_set() and not self.stop_threads:
            self._send_on_all_sockets(bound, msg)
            found_event.wait(0.6)

        for _, udp in bound:
            try:
                udp.close()
            except Exception:
                pass
        self.udp_socks.clear()

        paired_ip = found_holder[0]
        if paired_ip:
            self.peer_ip = paired_ip
            self.is_paired = True
            self.root.after(0, self.update_controls_ui)
            self.root.after(0, lambda: messagebox.showinfo("WifiSend", "Success", parent=self.root))
        else:
            self.root.after(0, lambda: messagebox.showerror("WifiSend", "Failed", parent=self.root))

    def select_files(self):
        paths = filedialog.askopenfilenames(title="Select Files to Send", parent=self.root)
        if not paths:
            return
        self.active_items = [x for x in self.active_items if x["status"] in ("Pending", "Transferring")]
        for p in paths:
            self.active_items.append({
                "id": f"{time.time_ns()}_{random.randint(100, 999)}",
                "path": p,
                "name": os.path.basename(p),
                "size": os.path.getsize(p),
                "progress": 0,
                "status": "Pending",
                "is_received": False
            })
        self.rebuild_file_list()

    def toggle_transfer(self):
        if self.is_transferring:
            self.cancel_flag = True
            self.is_transferring = False
            self.update_controls_ui()
            return

        pending = [x for x in self.active_items if x["status"] != "Success"]
        if not pending:
            self.select_files()
            return

        if not self.peer_ip:
            messagebox.showwarning("WifiSend", "Not paired with any device", parent=self.root)
            return

        self.active_items = pending
        self.rebuild_file_list()
        self.cancel_flag = False
        self.is_transferring = True
        self.update_controls_ui()
        threading.Thread(target=self._send_batch_worker, args=(pending,), daemon=True).start()

    def _send_batch_worker(self, items):
        sock = None
        last_err = ""
        for attempt in range(3):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(10)
                sock.connect((self.peer_ip, TCP_PORT))
                sock.settimeout(60)
                break
            except Exception as e:
                last_err = str(e)
                try:
                    if sock:
                        sock.close()
                except Exception:
                    pass
                sock = None
                time.sleep(0.5)

        if sock is None:
            self.is_transferring = False
            self.root.after(0, self.update_controls_ui)
            self.root.after(
                0,
                lambda: messagebox.showerror(
                    "WifiSend",
                    f"Cannot connect to {self.peer_ip}:{TCP_PORT}\n\nError: {last_err}",
                    parent=self.root
                )
            )
            return

        try:
            stream = DataStream(sock)

            total_size = sum(x["size"] for x in items)
            preview = ", ".join(x["name"] for x in items[:3])
            if len(items) > 3:
                preview += f" +{len(items) - 3} more"

            stream.write_utf("BATCH_REQUEST")
            stream.write_int(len(items))
            stream.write_long(total_size)
            stream.write_utf(preview)

            for x in items:
                x["status"] = "Waiting Approval"
                self.root.after(0, lambda i=x: self.update_single_item_ui(i))

            decision = stream.read_utf()
            if decision != "ACCEPTED":
                for x in items:
                    x["status"] = "Failed"
                    self.add_history("Sent - Declined", x["name"])
                    self.root.after(0, lambda i=x: self.update_single_item_ui(i))
                self.root.after(0, lambda: messagebox.showwarning("WifiSend", "Receiver declined transfer", parent=self.root))
                return

            for item in items:
                if self.cancel_flag:
                    item["status"] = "Failed"
                    self.add_history("Sent - Cancelled", item["name"])
                    self.root.after(0, lambda i=item: self.update_single_item_ui(i))
                    break

                item["status"] = "Transferring"
                self.root.after(0, lambda i=item: self.update_single_item_ui(i))

                try:
                    stream.write_utf(item["name"])
                    stream.write_long(item["size"])

                    sent = 0
                    last_pct = -1
                    with open(item["path"], "rb") as f:
                        while True:
                            if self.cancel_flag:
                                raise InterruptedError("Cancelled")
                            chunk = f.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            sock.sendall(chunk)
                            sent += len(chunk)
                            pct = int((sent * 99) / item["size"]) if item["size"] > 0 else 99
                            if pct != last_pct:
                                last_pct = pct
                                item["progress"] = pct
                                self.root.after(0, lambda i=item: self.update_single_item_ui(i))

                    ack = stream.read_utf()
                    if ack == "FILE_OK":
                        item["progress"] = 100
                        item["status"] = "Success"
                        self.add_history("Sent - Success", item["name"])
                    else:
                        item["status"] = "Failed"
                        self.add_history("Sent - Failed", item["name"])
                except Exception as e:
                    item["status"] = "Failed"
                    self.add_history("Sent - Failed", item["name"])
                    self.root.after(0, lambda i=item: self.update_single_item_ui(i))
                    self.root.after(0, lambda msg=str(e): messagebox.showerror("WifiSend", f"Send Error: {msg}", parent=self.root))
                    break
                self.root.after(0, lambda i=item: self.update_single_item_ui(i))
        except Exception as e:
            self.root.after(0, lambda msg=str(e): messagebox.showerror("WifiSend", f"Transfer Failed: {msg}", parent=self.root))
        finally:
            self.is_transferring = False
            self.root.after(0, self.update_controls_ui)
            try:
                sock.close()
            except Exception:
                pass

    def _format_status_text(self, item):
        status = item["status"]
        pct = item["progress"]
        if status == "Pending":
            return "Pending (0%)"
        elif status == "Waiting Approval":
            return "Waiting for Receiver Approval..."
        elif status == "Transferring":
            return f"Transferring ({pct}%)"
        elif status == "Success":
            return "Success (100%)"
        else:
            return f"Failed ({pct}%)"

    def rebuild_file_list(self):
        for w in self.scrollable_list.winfo_children():
            w.destroy()
        self.item_widgets.clear()

        night = self.config.get("night_mode", False)
        card_bg = "#1E1E1E" if night else "#F5F9FC"
        fg = "#FFFFFF" if night else "#000000"

        for item in self.active_items:
            card = tk.Frame(self.scrollable_list, bg=card_bg, padx=10, pady=8, highlightbackground="#81D4FA", highlightthickness=1)
            card.pack(fill="x", pady=4)

            top_row = tk.Frame(card, bg=card_bg)
            top_row.pack(fill="x")

            lbl_st = tk.Label(top_row, text=self._format_status_text(item), font=("Segoe UI", 9, "bold"), bg=card_bg, fg=self.sky_blue, anchor="w")
            lbl_st.pack(side="left")

            btn_open = tk.Button(
                top_row, text="Open", font=("Segoe UI", 8, "bold"),
                bg=self.sky_blue, fg="white", relief="flat", padx=10, pady=2,
                cursor="hand2", command=lambda p=item.get("path", ""): self.open_file_location(p)
            )
            if item.get("is_received") and item["status"] == "Success":
                btn_open.pack(side="right")

            lbl_nm = tk.Label(card, text=item["name"], font=("Segoe UI", 10, "bold"), bg=card_bg, fg=fg, anchor="w")
            lbl_nm.pack(fill="x", pady=(2, 4))

            pb = ttk.Progressbar(card, maximum=100, value=item["progress"])
            pb.pack(fill="x")

            self.item_widgets[item["id"]] = {"lbl_status": lbl_st, "pb": pb, "btn_open": btn_open}

    def update_single_item_ui(self, item):
        widgets = self.item_widgets.get(item["id"])
        if not widgets:
            self.rebuild_file_list()
            return
        try:
            widgets["lbl_status"].configure(text=self._format_status_text(item))
            widgets["pb"]["value"] = item["progress"]
            if item.get("is_received") and item["status"] == "Success":
                widgets["btn_open"].pack(side="right")
        except Exception:
            pass

    def add_history(self, status: str, file_name: str):
        records = self.load_json(self.history_path, [])
        records.insert(0, {
            "status": status,
            "name": file_name,
            "time": datetime.now().strftime("%d %b %Y, %I:%M %p")
        })
        self.save_json(self.history_path, records)

    def open_history(self):
        win = tk.Toplevel(self.root)
        self.apply_window_icon(win)
        win.title("Transfer History - WifiSend")
        win.geometry("520x460")
        night = self.config.get("night_mode", False)
        bg = "#121212" if night else "#FFFFFF"
        card_bg = "#1E1E1E" if night else "#F5F9FC"
        fg = "#FFFFFF" if night else "#000000"
        win.configure(bg=bg)

        top = tk.Frame(win, bg=bg, padx=15, pady=12)
        top.pack(fill="x")

        tk.Label(top, text="Transfer History", font=("Segoe UI", 16, "bold"), bg=bg, fg=self.sky_blue).pack(side="left")

        def clear_all():
            self.save_json(self.history_path, [])
            refresh_list()

        tk.Button(
            top, text="Clear History", font=("Segoe UI", 9, "bold"),
            bg=self.sky_blue, fg="white", relief="flat", padx=12, pady=5,
            cursor="hand2", command=clear_all
        ).pack(side="right")

        canvas = tk.Canvas(win, bg=bg, highlightthickness=0)
        sb = ttk.Scrollbar(win, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=bg, padx=15)
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        c_win = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(c_win, width=e.width))
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        def refresh_list():
            for w in inner.winfo_children():
                w.destroy()
            records = self.load_json(self.history_path, [])
            if not records:
                tk.Label(inner, text="No transfer history yet.", bg=bg, fg="#888888", font=("Segoe UI", 11)).pack(pady=30)
                return

            for idx, rec in enumerate(records):
                card = tk.Frame(inner, bg=card_bg, padx=10, pady=8, highlightbackground="#81D4FA", highlightthickness=1)
                card.pack(fill="x", pady=4)

                row1 = tk.Frame(card, bg=card_bg)
                row1.pack(fill="x")
                tk.Label(row1, text=rec.get("status", ""), font=("Segoe UI", 9, "bold"), bg=card_bg, fg=self.sky_blue).pack(side="left")

                def make_del(i):
                    return lambda: delete_one(i)

                tk.Button(
                    row1, text="Delete", font=("Segoe UI", 8, "bold"),
                    bg=self.danger_red, fg="white", relief="flat", padx=8, pady=2,
                    cursor="hand2", command=make_del(idx)
                ).pack(side="right")

                tk.Label(card, text=rec.get("name", ""), font=("Segoe UI", 10, "bold"), bg=card_bg, fg=fg, anchor="w").pack(fill="x", pady=2)
                tk.Label(card, text=rec.get("time", ""), font=("Segoe UI", 8), bg=card_bg, fg="#888888", anchor="w").pack(fill="x")

        def delete_one(index):
            records = self.load_json(self.history_path, [])
            if 0 <= index < len(records):
                records.pop(index)
                self.save_json(self.history_path, records)
                refresh_list()

        refresh_list()

    def open_settings(self):
        win = tk.Toplevel(self.root)
        self.apply_window_icon(win)
        win.title("Settings - WifiSend")
        win.geometry("500x440")
        night = self.config.get("night_mode", False)
        bg = "#121212" if night else "#FFFFFF"
        fg = "#FFFFFF" if night else "#000000"
        win.configure(bg=bg, padx=20, pady=15)

        tk.Label(win, text="Settings", font=("Segoe UI", 16, "bold"), bg=bg, fg=self.sky_blue).pack(anchor="w", pady=(0, 10))

        night_var = tk.BooleanVar(value=night)

        def on_night_toggle():
            self.config["night_mode"] = night_var.get()
            self.save_json(self.config_path, self.config)
            self.apply_theme()
            win.destroy()
            self.open_settings()

        tk.Checkbutton(
            win, text="Night Mode", variable=night_var,
            font=("Segoe UI", 11), bg=bg, fg=fg, selectcolor=bg,
            activebackground=bg, activeforeground=fg, command=on_night_toggle
        ).pack(anchor="w", pady=4)

        tk.Label(
            win, text="Allowed Network Profiles (Select One or Both):",
            font=("Segoe UI", 10, "bold"), bg=bg, fg=fg
        ).pack(anchor="w", pady=(12, 4))

        priv_var = tk.BooleanVar(value=self.config.get("allow_private", True))
        pub_var = tk.BooleanVar(value=self.config.get("allow_public", True))

        net_chk_row = tk.Frame(win, bg=bg)
        net_chk_row.pack(anchor="w", pady=2)

        tk.Checkbutton(
            net_chk_row, text="Private Network", variable=priv_var,
            font=("Segoe UI", 10), bg=bg, fg=fg, selectcolor=bg,
            activebackground=bg, activeforeground=fg
        ).pack(side="left", padx=(0, 16))

        tk.Checkbutton(
            net_chk_row, text="Public Network", variable=pub_var,
            font=("Segoe UI", 10), bg=bg, fg=fg, selectcolor=bg,
            activebackground=bg, activeforeground=fg
        ).pack(side="left")

        def save_and_apply_profiles():
            allow_priv = priv_var.get()
            allow_pub = pub_var.get()
            if not allow_priv and not allow_pub:
                messagebox.showwarning("WifiSend", "Please select at least Private or Public network.", parent=win)
                return
            self.config["allow_private"] = allow_priv
            self.config["allow_public"] = allow_pub
            self.save_json(self.config_path, self.config)
            apply_windows_network_profiles(allow_priv, allow_pub, interactive=True)
            messagebox.showinfo("WifiSend", "Network profile & firewall rules updated!", parent=win)

        tk.Button(
            win, text="Apply Network Profile", font=("Segoe UI", 9, "bold"),
            bg=self.sky_blue, fg="white", relief="flat", padx=12, pady=5,
            cursor="hand2", command=save_and_apply_profiles
        ).pack(anchor="w", pady=(6, 10))

        tk.Label(win, text="Receive Folder Location:", font=("Segoe UI", 10, "bold"), bg=bg, fg=fg).pack(anchor="w", pady=(8, 4))
        lbl_folder = tk.Label(win, text=self.config["receive_folder"], font=("Segoe UI", 9), bg=bg, fg=self.sky_blue, wraplength=440, justify="left")
        lbl_folder.pack(anchor="w")

        btn_row = tk.Frame(win, bg=bg)
        btn_row.pack(anchor="w", pady=10)

        def change_folder():
            folder = filedialog.askdirectory(title="Select Receive Folder", parent=win)
            if folder:
                self.config["receive_folder"] = folder
                self.save_json(self.config_path, self.config)
                lbl_folder.configure(text=folder)

        def open_folder():
            os.makedirs(self.config["receive_folder"], exist_ok=True)
            if sys.platform == "win32":
                os.startfile(self.config["receive_folder"])
            else:
                subprocess.Popen(["xdg-open", self.config["receive_folder"]])

        tk.Button(
            btn_row, text="Change Receive Folder", font=("Segoe UI", 9, "bold"),
            bg=self.sky_blue, fg="white", relief="flat", padx=12, pady=6,
            cursor="hand2", command=change_folder
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            btn_row, text="Open Folder", font=("Segoe UI", 9, "bold"),
            bg=self.sky_blue, fg="white", relief="flat", padx=12, pady=6,
            cursor="hand2", command=open_folder
        ).pack(side="left")

        tk.Label(
            win, text=f"App Version: {APP_VERSION}",
            font=("Segoe UI", 9, "bold"), bg=bg, fg="#888888"
        ).pack(side="bottom", pady=(10, 0))

    def on_close(self):
        self.reset_for_mode_switch()
        self.root.destroy()


if __name__ == "__main__":
    if HAS_DND:
        root = TkinterDnD.Tk()
    else:
        root = tk.Tk()
    app = WifiSendPCApp(root)
    root.mainloop()
