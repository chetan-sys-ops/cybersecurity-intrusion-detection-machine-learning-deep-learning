"""Administrator-run IPv4 capture and firewall agent. No Npcap driver is required."""
import argparse
from collections import defaultdict
import json
import ctypes
import hashlib
import logging
import os
from pathlib import Path
import socket
import struct
import subprocess
import threading
import time

import joblib
import numpy as np
import pandas as pd
import psutil
from experiment import predict
from firewall_control import is_admin, WindowsFirewall, ResponseWorker
from security_store import Store


def interfaces():
    return [{'name': name, 'ip': entry.address} for name, entries in psutil.net_if_addrs().items()
            for entry in entries if entry.family == socket.AF_INET and not entry.address.startswith('127.')]


def gateway_ips():
    try:
        result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                                 "Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -ExpandProperty NextHop | ConvertTo-Json -Compress"],
                                capture_output=True, text=True, timeout=10,
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        value = json.loads(result.stdout) if result.returncode == 0 and result.stdout.strip() else []
        return [value] if isinstance(value, str) else value
    except Exception:
        return []


def parse_packet(packet):
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    header = (packet[0] & 15) * 4
    if header < 20 or len(packet) < header + 8:
        return None
    # Ignore fragments; transport metadata may not be available or reliable.
    if struct.unpack('!H', packet[6:8])[0] & 0x3fff:
        return None
    protocol = packet[9]
    if protocol not in [6, 17]:
        return None
    src, dst = socket.inet_ntoa(packet[12:16]), socket.inet_ntoa(packet[16:20])
    sport, dport = struct.unpack('!HH', packet[header:header + 4])
    flags = 0
    transport_header = 8
    if protocol == 6:
        if len(packet) < header + 20:
            return None
        transport_header = (packet[header + 12] >> 4) * 4
        if transport_header < 20:
            return None
        flags = packet[header + 13]
    if len(packet) < header + transport_header:
        return None
    return src, dst, sport, dport, protocol, flags, len(packet) - header - transport_header


class FlowWindow:
    def __init__(self, local_ip):
        self.local_ip = local_ip
        self.flows = {}

    def add(self, packet, timestamp):
        parsed = parse_packet(packet)
        if not parsed:
            return
        src, dst, sport, dport, proto, flags, size = parsed
        endpoint = ((src, sport), (dst, dport))
        key = tuple(sorted(endpoint)) + (proto,)
        if key not in self.flows:
            if len(self.flows) >= 1000:
                return
            self.flows[key] = {'first': endpoint, 'times': [], 'fwd_times': [], 'bwd_times': [],
                               'fwd_len': [], 'bwd_len': [], 'syn': 0}
        flow = self.flows[key]
        if len(flow['times']) >= 4096:
            return
        forward = flow['first'] == endpoint
        flow['times'].append(timestamp)
        flow['fwd_times' if forward else 'bwd_times'].append(timestamp)
        flow['fwd_len' if forward else 'bwd_len'].append(size)
        flow['syn'] += bool(flags & 2)

    def drain(self):
        records = []
        for key, flow in self.flows.items():
            if len(flow['times']) < 2:
                continue
            times = np.asarray(flow['times'])
            duration = max(float(times.max() - times.min()), 1e-6)
            fwd, bwd = np.array(flow['fwd_len']), np.array(flow['bwd_len'])
            lengths = np.r_[fwd, bwd]
            def iat(values):
                return float(np.diff(values).mean() * 1e6) if len(values) > 1 else 0.
            features = {'flow_duration': duration * 1e6, 'tot_fwd_pkts': len(fwd), 'tot_bwd_pkts': len(bwd),
                        'fwd_pkt_len_mean': float(fwd.mean()) if len(fwd) else 0.,
                        'bwd_pkt_len_mean': float(bwd.mean()) if len(bwd) else 0.,
                        'flow_bytes_s': float(lengths.sum() / duration), 'flow_pkts_s': len(lengths) / duration,
                        'fwd_iat_mean': iat(flow['fwd_times']), 'bwd_iat_mean': iat(flow['bwd_times']),
                        'pkt_len_var': float(lengths.var(ddof=1)) if len(lengths) > 1 else 0.,
                        'syn_flag_cnt': flow['syn'], 'down_up_ratio': len(bwd) / max(1, len(fwd))}
            src, dst = flow['first']
            remote = dst[0] if src[0] == self.local_ip else src[0]
            records.append({'features': features, 'remote_ip': remote,
                            'metadata': {'source_ip': src[0], 'destination_ip': dst[0], 'source_port': src[1],
                                         'destination_port': dst[1], 'protocol': key[-1], 'packet_count': len(times),
                                         'feature_adapter': 'experimental five-second IPv4 flow window'}})
        self.flows.clear()
        return records


class Capture:
    def __init__(self, store, bundle_path):
        self.store = store
        self.bundle_path = bundle_path
        self.stop_event = threading.Event()
        self.thread = None
        self.ip, self.error, self.packets = '', '', 0
        self.running = False
        self.sock = None

    def start(self, ip):
        self.stop()
        if ip not in [v['ip'] for v in interfaces()]:
            raise ValueError('Capture interface is no longer present.')
        bundle = joblib.load(self.bundle_path)
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        try:
            sock.bind((ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            sock.settimeout(.5)
        except Exception:
            sock.close()
            raise
        self.sock, self.ip, self.error, self.packets = sock, ip, '', 0
        self.stop_event.clear()
        self.running = True
        self.thread = threading.Thread(target=self._run, args=(sock, bundle), daemon=True)
        self.thread.start()

    def _run(self, sock, bundle):
        window = FlowWindow(self.ip)
        flushed = time.monotonic()
        try:
            while not self.stop_event.is_set():
                try:
                    packet = sock.recv(65535)
                    self.packets += 1
                    window.add(packet, time.time())
                except socket.timeout:
                    pass
                if time.monotonic() - flushed >= 5:
                    records = window.drain()
                    if records:
                        output = predict(bundle, pd.DataFrame([v['features'] for v in records]))
                        for row, result in zip(records, output.to_dict('records')):
                            row.update(result)
                        self.store.ingest(records, 'live')
                    flushed = time.monotonic()
        except Exception as exc:
            if not self.stop_event.is_set():
                self.error = str(exc)
        finally:
            self.running = False

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=10)
        if self.sock:
            try:
                self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
            self.sock.close()
        self.sock, self.thread, self.running = None, None, False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', type=Path)
    parser.add_argument('--cleanup', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    if not is_admin():
        raise SystemExit('Windows administrator privileges are required. Use run_live_admin.bat.')
    state_dir = args.state_dir or Path(os.environ.get('SENTINEL_STATE_DIR', str(root / 'runtime')))
    state_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(filename=state_dir / 'agent.log', level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    store = Store(state_dir / 'sentinel.sqlite3')
    firewall = WindowsFirewall(root)
    if args.cleanup:
        for block in store.active_blocks():
            firewall.unblock(block['id'], block['ip'])
            store.set_block_state(block['id'], 'removed')
        return
    mutex_name = 'Local\\SentinelIDS-' + hashlib.sha256(str(root).lower().encode()).hexdigest()[:12]
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateMutexW.restype = ctypes.c_void_p
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    mutex = kernel.CreateMutexW(None, False, mutex_name)
    if not mutex:
        raise OSError(ctypes.get_last_error(), 'Could not acquire the agent instance lock.')
    if ctypes.get_last_error() == 183:
        logging.warning('Another Sentinel agent is already running for this project.')
        kernel.CloseHandle(mutex)
        return
    logging.info('Windows agent started; capture remains off until an authorized request.')
    capture = Capture(store, root / 'outputs/cicids2017_real/rf_iforest.joblib')
    worker = ResponseWorker(store, firewall, capture)
    local_interfaces = interfaces()
    protected = [v['ip'] for v in local_interfaces] + gateway_ips() + ['127.0.0.1', '::1']
    try:
        while True:
            store.heartbeat({'pid': os.getpid(), 'status': 'ready', 'capture_running': capture.running,
                             'capture_ip': capture.ip, 'packet_count': capture.packets, 'capture_error': capture.error,
                             'interfaces': local_interfaces, 'protected_ips': protected})
            worker.tick()
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        capture.stop()
        store.heartbeat({'status': 'offline', 'capture_running': False, 'interfaces': local_interfaces, 'protected_ips': protected})
        kernel.CloseHandle(mutex)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        logging.exception('Agent stopped after an error.')
        raise
