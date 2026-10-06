import io
import socket
import struct
from pypdf import PdfReader
from live_agent import FlowWindow, parse_packet
from pdf_reports import build_report


def packet(src, dst, sport, dport, size):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40 + size, 0, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    tcp = struct.pack('!HHLLBBHHH', sport, dport, 0, 0, 0x50, 2, 1024, 0, 0)
    return ip + tcp + b'x' * size


def test_raw_ipv4_parser_and_flow_window():
    first = packet('192.168.1.2', '203.0.113.20', 50000, 443, 50)
    assert parse_packet(first)[:5] == ('192.168.1.2', '203.0.113.20', 50000, 443, 6)
    assert parse_packet(b'bad') is None
    window = FlowWindow('192.168.1.2')
    window.add(first, 1000.)
    window.add(packet('203.0.113.20', '192.168.1.2', 443, 50000, 100), 1001.)
    rows = window.drain()
    assert len(rows) == 1 and rows[0]['remote_ip'] == '203.0.113.20'
    assert rows[0]['features']['flow_duration'] == 1_000_000
    assert rows[0]['features']['tot_fwd_pkts'] == 1 and rows[0]['features']['tot_bwd_pkts'] == 1
    assert rows[0]['features']['pkt_len_var'] == 1250
    assert window.drain() == []


def test_pdf_is_readable_and_escapes_supplied_content():
    pdf = build_report({'title': 'Security validation', 'report_id': 'test-report',
                        'analyst': 'Analyst <not markup>', 'role': 'analyst',
                        'scope': 'Test fixture only, not real network telemetry.',
                        'predictions': [{'prediction': 'Benign', 'remote_ip': '203.0.113.20', 'known_model_confidence': .8, 'anomaly_score': .2}],
                        'limitations': ['The fixture does not claim a live threat.']})
    reader = PdfReader(io.BytesIO(pdf))
    text = '\n'.join(page.extract_text() for page in reader.pages)
    assert pdf.startswith(b'%PDF') and len(reader.pages) >= 1
    assert 'SENTINEL IDS' in text and 'not markup' in text and 'Page 1' in text
