from scapy.all import ARP, Ether, srp, conf
import socket
import struct

def get_local_subnet():
    """Detect the local network subnet automatically."""
    hostname = socket.gethostname()
    local_ip = socket.gethostbyname(hostname)
    # Convert IP to network with /24 mask
    ip_parts = local_ip.split('.')
    subnet = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
    return subnet

def scan_network(ip_range=None):
    """
    Scans the local network for connected devices.
    Returns a list of dictionaries with IP and MAC addresses.
    """
    if ip_range is None:
        ip_range = get_local_subnet()

    try:
        arp_request = ARP(pdst=ip_range)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_broadcast = broadcast / arp_request

        answered_list = srp(arp_request_broadcast, timeout=2, verbose=False)[0]

        devices = []
        for element in answered_list:
            devices.append({
                "ip": element[1].psrc,
                "mac": element[1].hwsrc
            })
        return devices

    except Exception as e:
        print(f"Error scanning network: {e}")
        return []