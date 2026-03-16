from scapy.all import sniff, DNS, IP
from collections import defaultdict, deque

# Store the last 10 domains per IP
recent_domains = defaultdict(lambda: deque(maxlen=10))

def process_packet(packet):
    """
    Callback function to process each captured packet.
    Extracts DNS query names and associates them with source IP.
    """
    if packet.haslayer(DNS) and packet.getlayer(DNS).qr == 0:  # DNS query
        src_ip = packet[IP].src
        query_name = packet[DNS].qd.qname.decode('utf-8').rstrip('.')
        recent_domains[src_ip].append(query_name)
        print(f"[{src_ip}] requested {query_name}")

def start_sniffer(interface=None):
    """
    Starts sniffing on the given network interface.
    If interface is None, Scapy chooses the default interface.
    """
    print("Starting DNS sniffer...")
    sniff(filter="udp port 53", prn=process_packet, store=False, iface=interface)

def get_recent_domains(ip):
    """
    Returns the 10 most recent domains requested by the given IP.
    """
    return list(recent_domains[ip])