import socket
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

def get_local_ip():
    """Returns the primary local IP address of the machine."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # We don't actually connect, this just determines the correct interface
        s.connect(('10.255.255.255', 1))
        ip = s.getsockname()[0]
    except Exception:
        ip = '127.0.0.1'
    finally:
        s.close()
    return ip

def scan(ip_range):
    """
    Sends an ARP request to the broadcast MAC address for all IPs in the range.
    Returns a list of dictionaries with IP and MAC addresses of devices that replied.
    """
    # 1. Create an ARP request for the target IP/Subnet
    arp_request = ARP(pdst=ip_range)
    
    # 2. Create an Ethernet frame with the broadcast MAC address (ff:ff:ff:ff:ff:ff)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    
    # 3. Combine them into a single packet
    arp_request_broadcast = broadcast/arp_request
    
    # 4. Send the packet and wait for responses
    # srp() sends and receives packets at layer 2 (Data Link Layer)
    answered_list = srp(arp_request_broadcast, timeout=2, verbose=False)[0]
    
    # 5. Parse the responses
    clients_list = []
    for element in answered_list:
        client_dict = {"ip": element[1].psrc, "mac": element[1].hwsrc}
        clients_list.append(client_dict)
    
    return clients_list

def print_result(results_list):
    """Prints the discovered devices in a nice table format."""
    print("IP Address\t\tMAC Address")
    print("-----------------------------------------")
    for client in results_list:
        print(f"{client['ip']:20}\t{client['mac']}")

if __name__ == "__main__":
    local_ip = get_local_ip()
    print(f"[*] Your Local IP is: {local_ip}")
    
    # We will assume a standard home network /24 subnet 
    # (e.g., if IP is 192.168.1.5, we scan 192.168.1.0/24)
    if local_ip != '127.0.0.1':
        ip_parts = local_ip.split('.')
        subnet = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
        
        print(f"[*] Scanning Subnet: {subnet}")
        print("[*] Sending ARP Broadcast... please wait...\n")
        
        # Perform the scan
        scan_result = scan(subnet)
        
        # Display the results
        print_result(scan_result)
    else:
        print("[!] Could not determine a valid local IP to scan.")
