"""Explicit, reversible per-IP Windows Firewall enforcement via a privileged agent."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from security_store import validate_ip


def is_admin():
    return os.name == 'nt' and bool(ctypes.windll.shell32.IsUserAnAdmin())


class WindowsFirewall:
    def __init__(self, root, runner=subprocess.run):
        self.root = Path(root).resolve()
        self.prefix = hashlib.sha256(str(self.root).lower().encode()).hexdigest()[:12]
        self.runner = runner

    def _run(self, operation, block_id, ip):
        if not re.fullmatch('[a-f0-9]{32}', str(block_id)):
            raise ValueError('Invalid Sentinel block identifier.')
        ip = validate_ip(ip)
        process = self.runner(['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned',
                               '-File', str(self.root / 'windows_firewall.ps1'), '-Operation', operation,
                               '-RuleId', block_id, '-ProjectPrefix', self.prefix, '-RemoteIp', ip],
                              capture_output=True, text=True, timeout=30,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if process.returncode:
            raise RuntimeError((process.stderr or process.stdout or 'Windows Firewall command failed.').strip()[-1000:])
        result = json.loads(process.stdout.strip())
        expected = 'active' if operation == 'Block' else 'removed'
        if operation != 'Check' and (result.get('state') != expected or result.get('ip') != ip):
            raise RuntimeError('Windows Firewall did not confirm the requested state.')
        if operation == 'Block' and len(result.get('rules', [])) != 2:
            raise RuntimeError('Both inbound and outbound block rules are required.')
        return result

    def block(self, block_id, ip):
        return self._run('Block', block_id, ip)['rules']

    def unblock(self, block_id, ip):
        return self._run('Unblock', block_id, ip)


class ResponseWorker:
    def __init__(self, store, firewall, capture=None):
        self.store, self.firewall, self.capture = store, firewall, capture

    def tick(self):
        for block in self.store.active_blocks():
            if block['expires_at'] <= self.store.clock():
                try:
                    self.firewall.unblock(block['id'], block['ip'])
                    self.store.set_block_state(block['id'], 'expired')
                except Exception:
                    self.store.set_block_state(block['id'], 'expiry_failed')
        for job in self.store.pending_jobs():
            if not self.store.claim_job(job['id']):
                continue
            try:
                self.store.authorize_job(job)
                self.store.set_job(job['id'], 'running')
                if job['action'] == 'block':
                    protected = self.store.heartbeat().get('protected_ips', [])
                    ip = validate_ip(job['ip'], protected)
                    rules = self.firewall.block(job['id'], ip)
                    try:
                        self.store.add_block(job, rules)
                    except Exception:
                        self.firewall.unblock(job['id'], ip)
                        raise
                elif job['action'] == 'unblock':
                    for block in self.store.active_blocks(job['ip']):
                        self.firewall.unblock(block['id'], block['ip'])
                        self.store.set_block_state(block['id'], 'removed')
                elif self.capture is None:
                    raise RuntimeError('Packet-capture agent is unavailable.')
                elif job['action'] == 'capture_start':
                    self.capture.start(job['ip'])
                else:
                    self.capture.stop()
                self.store.set_job(job['id'], 'applied')
            except Exception as exc:
                self.store.set_job(job['id'], 'failed', str(exc))
