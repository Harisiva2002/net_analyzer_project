from scapy.sendrecv import sniff
from scapy.layers.inet import IP

def packet_callback(packet):
    """
    This function is called whenever a new packet is captured.
    It checks if the packet contains an IP layer and prints the addresses.
    """
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        print(f"Source IP: {src_ip:15} -> Destination IP: {dst_ip:15}")

def start_capture(interface=None, packet_count=0):
    """
    Starts sniffing network packets.
    
    :param interface: The network interface to listen on (e.g., 'eth0', 'Wi-Fi'). 
                      If None, scapy uses the default interface.
    :param packet_count: Number of packets to capture. 0 means infinite.
    """
    print(f"[*] Starting packet capture...")
    print(f"[*] Interface: {interface if interface else 'Default'}")
    print(f"[*] Press Ctrl+C to stop sniffing.")
    print("-" * 50)
    
    try:
        # promisc=True enables promiscuous mode to capture packets from other devices (if the adapter supports it)
        sniff(iface=interface, prn=packet_callback, store=0, count=packet_count, promisc=True)
    except PermissionError:
        print("\n[!] Error: You need administrative/root privileges to capture network traffic.")
        print("[!] On Windows, run your terminal or IDE as Administrator.")
        print("[!] On Linux/macOS, run the script using 'sudo'.")
    except KeyboardInterrupt:
        print("\n[*] Capture stopped by user.")

if __name__ == "__main__":
    # You can specify a specific interface name like 'Wi-Fi' or 'Ethernet' on Windows, 
    # or 'eth0', 'wlan0' on Linux. Leaving it as None tries the default interface.
    target_interface = None 
    
    # Set to 0 to capture continuously until you press Ctrl+C, 
    # or set a specific number like 100 to stop automatically.
    number_of_packets = 0 
    
    start_capture(interface=target_interface, packet_count=number_of_packets)
