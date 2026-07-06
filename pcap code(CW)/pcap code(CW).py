import struct
import datetime
import socket
import re

class PCAPAnalyser:
    def __init__(self, file_path):
        self.file_path = file_path
        self.global_header = None
        self.byteorder = None
#Task 1-----------------------------------------------------------------------------------------------------------------------------
    def read_global_header(self):
        """Reads the global header from the PCAP file."""
        try:
            with open(self.file_path, 'rb') as file:
                self.global_header = file.read(24)
        except FileNotFoundError:
            raise FileNotFoundError(f"File at path {self.file_path} was not found.")
        except Exception as e:
            raise Exception(f"An error occurred while reading the file: {e}")

    def analyse_header(self):
        """Analyses the global header for required information."""
        if not self.global_header or len(self.global_header) < 24:
            raise ValueError("Invalid PCAP file: Global header is incomplete.")

        # Magic number and endianness
        magic_number = self.global_header[:4]
        if magic_number == b'\xd4\xc3\xb2\xa1':
            self.byteorder = 'little'
        elif magic_number == b'\xa1\xb2\xc3\xd4':
            self.byteorder = 'big'
        else:
            raise ValueError("Unrecognized magic number.")

        try:
            major_version = int.from_bytes(self.global_header[4:6], self.byteorder)
            minor_version = int.from_bytes(self.global_header[6:8], self.byteorder)
            snap_length = int.from_bytes(self.global_header[16:20], self.byteorder)
            data_link_type = int.from_bytes(self.global_header[20:24], self.byteorder)
        except Exception as e:
            raise ValueError(f"Error while unpacking the header: {e}")

        return {
            "Magic Number": magic_number.hex(),
            "Major Version": major_version,
            "Minor Version": minor_version,
            "Snap Length": snap_length,
            "Data Link Type": data_link_type
        }
    
#Task 2 -------------------------------------------------------------------------------------------------------------------------------
    def read_first_packet(self):
        """Reads the first packet from the PCAP file."""
        try:
            with open(self.file_path, 'rb') as file:
                file.seek(24)  # Skip global header
                packet_header = file.read(16)  # Packet header is 16 bytes

                if len(packet_header) < 16:
                    raise ValueError("Incomplete packet header.")

                ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', packet_header)
                
                #debugging information
                print(f"Timestamp (sec): {ts_sec}, Timestamp (usec): {ts_usec}, "
                      f"Included Length: {incl_len}, Original Length: {orig_len}")

                packet_data = file.read(incl_len)
                print(f"Expected Packet Data Length: {incl_len}, Actual Packet Data Length: {len(packet_data)}")

                #Handle mismatched length
                if len(packet_data) != incl_len:
                    print("Warning: Mismatch in packet length. Skipping this packet.")
                    return None

                return ts_sec, ts_usec, incl_len, orig_len, packet_data

        except Exception as e:
            raise Exception(f"Error reading the first packet: {e}")

    def analyse_dhcp_frame(self):
        """Analyses the first DHCP frame and extracts required information."""
        result = self.read_first_packet()
        if not result:
            return None

        ts_sec, ts_usec, incl_len, orig_len, packet_data = result
        timestamp = datetime.datetime.utcfromtimestamp(ts_sec + ts_usec / 1_000_000) #GMT TIMESTAMP

        #Parse Ethernet header
        eth_header = packet_data[:14]
        dest_mac, src_mac, eth_type = struct.unpack('!6s6sH', eth_header)
        dest_mac = ':'.join(format(b, '02x') for b in dest_mac)
        src_mac = ':'.join(format(b, '02x') for b in src_mac)

        print(f"Ethernet Header: Src MAC: {src_mac}, Dest MAC: {dest_mac}, Eth Type: {hex(eth_type)}")

        if eth_type != 0x0800:
            print("Not an IPv4 packet. Skipping...")
            return None

        #parse ip header
        ip_header = packet_data[14:34]
        version_ihl, tos, total_length, identification, flags_frag_offset, ttl, protocol, header_checksum, src_ip_bytes, dest_ip_bytes = struct.unpack('!BBHHHBBH4s4s', ip_header)
        src_ip = socket.inet_ntoa(src_ip_bytes)
        dest_ip = socket.inet_ntoa(dest_ip_bytes)

        print(f"IP Header: Protocol: {protocol}, Src IP: {src_ip}, Dest IP: {dest_ip}")

        #Check if the protcol is UDP
        if protocol != 17:
            print("This is not a UDP packet. Skipping...")
            return None

        udp_header = packet_data[34:42]
        src_port, dest_port, udp_length, udp_checksum = struct.unpack('!HHHH', udp_header)

        print(f"UDP Header: Src Port: {src_port}, Dest Port: {dest_port}")

        
        if src_port not in [67, 68] and dest_port not in [67, 68]:
            print("This is not a DHCP packet. Skipping...")
            return None

        try:   #get hostname of the PC
            host_name = socket.gethostname()
        except Exception :
            host_name = "Unknown"

        #output the analysed information
        return {
            "Timestamp": f"{ts_sec}.{ts_usec}",
            "GMT Time": timestamp.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
            "Frame Length": incl_len,
            "Source MAC Address": src_mac,
            "Destination MAC Address": dest_mac,
            "Source IP Address": src_ip,
            "Destination IP Address": dest_ip,
            "Host PC Name": host_name,
        }

    def display_dhcp_analysis(self):
        """Displays the DHCP frame analysis."""
        try:
            analysis = self.analyse_dhcp_frame()
            if analysis:
                print("DHCP Frame Analysis:")
                for key, value in analysis.items():
                    print(f"{key}: {value}")
            else:
                print("No valid DHCP frame found.")
        except Exception as e:
            print(f"Error occurred during DHCP analysis: {e}")

    def display_global_header_analysis(self):
        """Displays the global header analysis."""
        try:
            header_analysis = self.analyse_header()
            print("Global Header Analysis:")
            for key, value in header_analysis.items():
                print(f"{key}: {value}")
        except Exception as e:
            print(f"Error occurred during global header analysis: {e}")

#Task 4-----------------------------------------------------------------------------------------------------------------------------------------
    def find_search_engine_queries(self):
        """Extracts search engine queries and recommended websites from HTTP traffic."""
        search_engines = {
            "bing.com": "q=",
            "google.com": "q=",
            "yahoo.com": "p=",
            "duckduckgo.com": "q="
            
        }
        queries_found = []
        recommended_sites = []

        try:
            with open(self.file_path, 'rb') as file:
                file.seek(24)  # Skip global header

                while True:
                    packet_header = file.read(16)
                    if len(packet_header) < 16:
                        break  # End of file
                    ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', packet_header)
                    packet_data = file.read(incl_len)
                    if len(packet_data) < 42:
                        continue
                    eth_type = struct.unpack('!H', packet_data[12:14])[0]
                    if eth_type != 0x0800:
                        continue
                    protocol = packet_data[23]
                    if protocol != 6:
                        continue
                    tcp_header_start = 14 + (packet_data[14] & 0x0F) * 4
                    if tcp_header_start + 20 > len(packet_data):
                        continue
                    src_port, dest_port = struct.unpack('!HH', packet_data[tcp_header_start:tcp_header_start+4])
                    if src_port != 80 and dest_port != 80:
                        continue
                    http_data = packet_data[tcp_header_start + 20:]
                    try:
                        http_text = http_data.decode(errors='ignore')
                        # Look for search queries in HTTP GET requests
                        for engine, param in search_engines.items():
                            if engine in http_text and param in http_text:
                                match = re.search(rf"{param}([^&\s]+)", http_text)
                                if match:
                                    search_query = match.group(1).replace("+", " ")
                                    queries_found.append((engine, search_query))
                        # Look for website redirections
                        redirect_match = re.search(r'Location: (https?://[^\s]+)', http_text)
                        if redirect_match:
                            recommended_sites.append(redirect_match.group(1))
                    except UnicodeDecodeError:
                        continue  # Skip unreadable packets

        except FileNotFoundError:
            print(f"File not found: {self.file_path}")
        except Exception as e:
            print(f"Error processing PCAP file: {e}")

        return queries_found, recommended_sites

    def display_search_queries(self):
        """Displays one extracted search query and the recommended website accessed."""
        queries, sites = self.find_search_engine_queries()
        if queries:
            # Only output the first search query found
            engine, query = queries[0]
            print("Search Engine Query Detected:")
            print(f"- Search Engine: {engine}, Query: {query}")
        else:
            print("No search queries detected.")

        if sites:
            # Only output the first website found
            recommended_site = sites[0]
            print("Recommended website accessed: ")
            print(f"- {recommended_site}")
        else:
            print("No recommended website detected.")

#Task 3----------------------------------------------------------------------------------------------------------------------------
    def find_top_domains(self):
        """Extracts suspicious .top domains from DNS packets."""
        detected_domains = set()
        domain_pattern = re.compile(r'([a-zA-Z0-9.-]+\.top)')
        try:
            with open(self.file_path, 'rb') as file:
                file.seek(24)  # Skip global header
                while True:
                    packet_header = file.read(16)
                    if len(packet_header) < 16:
                        break
                    ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', packet_header)
                    packet_data = file.read(incl_len)
                    if len(packet_data) < 42:
                        continue
                    eth_type = struct.unpack('!H', packet_data[12:14])[0]
                    if eth_type != 0x0800:
                        continue
                    protocol = packet_data[23]
                    if protocol != 17:
                        continue
                    udp_header_start = 14 + (packet_data[14] & 0x0F) * 4
                    if udp_header_start + 8 > len(packet_data):
                        continue
                    src_port, dest_port = struct.unpack('!HH', packet_data[udp_header_start:udp_header_start+4])
                    if src_port != 53 and dest_port != 53:
                        continue
                    dns_data = packet_data[udp_header_start + 8:]
                    if len(dns_data) < 12:
                        continue
                    qd_count = struct.unpack('!H', dns_data[4:6])[0]
                    index = 12
                    for _ in range(qd_count):
                        domain_parts = []
                        while index < len(dns_data):
                            length = dns_data[index]
                            if length == 0:
                                break
                            domain_parts.append(dns_data[index+1:index+1+length].decode(errors='ignore'))
                            index += length + 1
                        domain_name = ".".join(domain_parts)
                        if domain_pattern.search(domain_name):
                            detected_domains.add(domain_name)
        except FileNotFoundError:
            print(f"File not found: {self.file_path}")
        except Exception as e:
            print(f"Error processing PCAP file: {e}")

        return detected_domains

    def display_top_domains(self):
        """Displays any suspicious '.top' domains detected in DNS traffic."""
        domains = self.find_top_domains()
        if domains:
            print("\nSuspicious '.top' domains detected:")
            for domain in domains:
                print(f"- {domain}")
        else:
            print("\nNo suspicious '.top' domains found.")

#Task 5--------------------------------------------------------------------------------------------------------------------------------
    def detect_port_scanning(self, threshold=5):
        """
        Detects potential port scanning activity by identifying source IP addresses
        that send TCP SYN packets (without an ACK) to multiple vulnerable destination ports.
        Only ports in the vulnerable_ports list are considered.
        """
        # Define a set of vulnerable ports 
        vulnerable_ports = {21, 22, 23, 25, 34, 35,38, 53, 68, 80, 110, 139,137, 143, 443, 445, 1433, 1434, 3389, 8080, 8443}
        suspicious_sources = {}

        try:
            with open(self.file_path, 'rb') as file:
                file.seek(24)  # Skip global header
                packet_count = 0
                syn_count = 0

                while True:
                    packet_header = file.read(16)
                    if len(packet_header) < 16:
                        break
                    ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', packet_header)
                    packet_data = file.read(incl_len)
                    if len(packet_data) < 42:
                        continue
                    eth_type = struct.unpack('!H', packet_data[12:14])[0]
                    if eth_type != 0x0800:
                        continue
                    protocol = packet_data[23]
                    if protocol != 6:  # Only TCP packets
                        continue
                    ihl = (packet_data[14] & 0x0F) * 4
                    if 14 + ihl > len(packet_data):
                        continue
                    src_ip_bytes = packet_data[14+12:14+16]
                    src_ip = socket.inet_ntoa(src_ip_bytes)
                    tcp_start = 14 + ihl
                    if tcp_start + 20 > len(packet_data):
                        continue
                    tcp_header = packet_data[tcp_start: tcp_start+20]
                    flags = tcp_header[13]
                    # Check for SYN flag (0x02) and absence of ACK (0x10)
                    if (flags & 0x02) and not (flags & 0x10):
                        dest_port = struct.unpack('!H', tcp_header[2:4])[0]
                        # Only consider the port if it is in our list of vulnerable ports
                        if dest_port in vulnerable_ports:
                            if src_ip not in suspicious_sources:
                                suspicious_sources[src_ip] = set()
                            suspicious_sources[src_ip].add(dest_port)
                            syn_count += 1
                    packet_count += 1

                # Filter sources that scanned at least 'threshold' number of vulnerable ports
                results = {ip: len(ports) for ip, ports in suspicious_sources.items() if len(ports) >= threshold}

                # Print detailed output
                if results:
                    print("Port Scanning Detected:")
                    for ip, port_count in results.items():
                        print(f"Source IP: {ip} scanned {port_count} vulnerable ports.")
                        print(f"  Vulnerable Ports: {sorted(list(suspicious_sources[ip]))}")
                else:
                    print("No port scanning activity detected.")

                # Print overall stats
                print(f"Total Packets Processed: {packet_count}")
                print(f"Total SYN packets without ACK: {syn_count}")

                return results
        except Exception as e:
            print(f"Error detecting port scanning: {e}")
            return {}

    def display_port_scanning(self, threshold=5):
        """Displays potential port scanning activity on vulnerable ports."""
        # Get the results of the port scanning detection
        results = self.detect_port_scanning(threshold)
    
        # Check if any suspicious sources were detected
        if results:
            print("Potential Port Scanning Activity Detected (on vulnerable ports):")
            # Iterate over the detected suspicious IP addresses
            for ip, count in results.items():
                # Display the source IP and the number of vulnerable ports it accessed
                print(f"- Source IP: {ip} scanned {count} vulnerable ports.")
                # Additionally, display the specific ports this IP attempted to access
                print(f"  Vulnerable Ports: {sorted(list(self.detect_port_scanning(threshold).get(ip, [])))}")
        else:
            # If no suspicious activity was detected
            print("No potential port scanning activity detected on vulnerable ports.")
   

if __name__ == "__main__":
    file_path = input("Enter the PCAP file path: ").strip()
    print("\n")
    analyser = PCAPAnalyser(file_path)
    try:
        analyser.read_global_header()
        analyser.display_global_header_analysis()
        print("\n")
        analyser.display_dhcp_analysis()
        print("\n")
        analyser.display_search_queries()
        print("\n")
        analyser.display_top_domains()
        print("\n")
        # Section 5: Display potential port scanning activity on vulnerable ports
        analyser.display_port_scanning(threshold=5)
    except Exception as e:
        print(f"An error occurred: {e}")