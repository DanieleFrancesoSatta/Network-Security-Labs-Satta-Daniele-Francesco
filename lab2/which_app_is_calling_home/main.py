import pyshark
import tqdm


file_capture_path='capture1.pcap'
c2_domain = 'syncbridge.example'


cap= pyshark.FileCapture(file_capture_path)


root_packet= None

# Search TLS handshakes for the configured C2 domain in the SNI extension.
for packet in tqdm.tqdm(cap,desc="Searching for C2 domain in TLS packets"):
    
    if 'tls' in packet:
        try:
            server_name = packet.tls.handshake_extensions_server_name
            normalized_server_name = server_name.lower()
            normalized_c2_domain = c2_domain.lower()
            # Match the exact domain or one of its subdomains.
            if (
                normalized_server_name == normalized_c2_domain
                or normalized_server_name.endswith(f".{normalized_c2_domain}")
            ):
                root_packet = packet
                print(f"Found C2 domain: {server_name} in packet: {packet.number}")
            
        except AttributeError:
            continue

# Use the identified packet's JA4 fingerprint as the malware signature.
if root_packet:
    try:
        malware_signature = root_packet.tls.handshake_ja4
    except AttributeError:
        print(f"Packet {root_packet.number} does not contain a JA4 signature.")
    else:
        print(f"Malware signature (JA4): {malware_signature}")
else:
    print(f"No TLS packet matched the C2 domain: {c2_domain}")

# Collect SNI fragments from all packets carrying the malware JA4 signature.
ja4_signatures_fragments = []
for packet in tqdm.tqdm(cap,desc="Searching for JA4 signature"):
    if 'tls' in packet:
        try:
            ja4_signature = packet.tls.handshake_ja4
            if ja4_signature == malware_signature:
                domain = packet.tls.handshake_extensions_server_name
                print(f"Found matching JA4 signature in packet: {packet.number}")
                # The first DNS label contributes one fragment to the reconstructed flag.
                sni= domain.split('.')[0]
                ja4_signatures_fragments.append(sni)

        except AttributeError:
            continue

# Verify the expected fragment count and reconstruct the flag.
if len(ja4_signatures_fragments) !=8:
    print(f"Error: Expected 8 unique JA4 signature fragments, but found {len(ja4_signatures_fragments)}.")
else:
    token = "".join(ja4_signatures_fragments)
    print(f"\n[!] FLAG: netsec{{{token}}}")