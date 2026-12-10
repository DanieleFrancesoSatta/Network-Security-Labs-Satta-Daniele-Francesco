import dpkt
import socket

# Packet capture containing the NAT traffic.
pcapPath="capture_1.pcap"

class Packet:
    """Store packet metadata and TCP/IP fields used for fingerprint matching."""
    def __init__(self, timestamp, tcp, ip,win=None,ttl=None,opt_types=None,mss=None,wscale=None):
        self.timestamp=timestamp
        self.tcp=tcp
        self.ip=ip
        self.win=win
        self.ttl=ttl
        self.opt_types=opt_types
        self.mss=mss
        self.wscale=wscale



def get_tcp_options(tcp):
    """Extract option types, MSS, and window scale from a TCP header."""

    opts = dpkt.tcp.parse_opts(tcp.opts)

    opt_types = tuple([o[0] for o in opts])

    mss = None
    wscale = None

    for opt_type, opt_data in opts:
        if opt_type == 2:   # MSS (Maximum Segment Size)
            mss = int.from_bytes(opt_data, 'big')
        elif opt_type == 3: # Window Scale
            wscale = opt_data[0]
        
    return opt_types, mss, wscale

# Load and retain all IP/TCP packets for later signature analysis.
packets= []
tupla_login = None
with open(pcapPath,"rb") as f:
    print(f"File '{pcapPath}' opened..\n")

    pcap= dpkt.pcap.Reader(f)

    # Skip non-IP and non-TCP packets, then record the parsed traffic.
    for timestamp, buff in pcap:
        eth=dpkt.ethernet.Ethernet(buff)

        if not isinstance(eth.data, dpkt.ip.IP): continue
        ip = eth.data

        if not isinstance(ip.data, dpkt.tcp.TCP): continue
        tcp = ip.data

        packets.append(Packet(timestamp, tcp, ip,ttl=ip.ttl,win=tcp.win,opt_types=get_tcp_options(tcp)[0],mss=get_tcp_options(tcp)[1],wscale=get_tcp_options(tcp)[2]))

        # Identify the 4-tuple of the admin login request.
        if tupla_login is None and tcp.data and b'POST /admin/login' in tcp.data:
            ip_src = socket.inet_ntoa(ip.src)
            ip_dst = socket.inet_ntoa(ip.dst)
            sport=tcp.sport
            dport=tcp.dport
            tupla_login= (ip_src,ip_dst,sport,dport)
            print(f"Login flow: {tupla_login}")

if tupla_login is None:
    raise SystemExit("No POST /admin/login request found in the capture.")

# Locate the initial SYN of the login flow to establish the OS signature.
login_packets = []
for packet in packets:
    ip = packet.ip
    tcp = packet.tcp
    ip_src = socket.inet_ntoa(ip.src)
    ip_dst = socket.inet_ntoa(ip.dst)
    sport=tcp.sport
    dport=tcp.dport
    flow_key= (ip_src,ip_dst,sport,dport)
    if flow_key==tupla_login and (tcp.flags & dpkt.tcp.TH_SYN) and not (tcp.flags & dpkt.tcp.TH_ACK):
        opt_types, mss, wscale = get_tcp_options(tcp)

        login_packets.append(Packet(
            packet.timestamp, tcp, ip,
            win=tcp.win,
            ttl=ip.ttl,
            opt_types=opt_types,
            mss=mss,
            wscale=wscale
        ))

        print(f"Found SYN packet for the login flow: {flow_key}")
        break

if not login_packets:
    raise SystemExit(f"No initial SYN found for login flow {tupla_login}.")
syn1_packet = login_packets[0]
dpkt
admin_flows= set()

# The signature combines TTL, window size, TCP options, MSS, and window scale.
admin_signature = (
    syn1_packet.ttl,
    syn1_packet.win,
    syn1_packet.opt_types,
    syn1_packet.mss,
    syn1_packet.wscale
)

# Find every client SYN that has the same TCP fingerprint as the login host.
for pkt in packets:
    if (pkt.tcp.flags & dpkt.tcp.TH_SYN) and not (pkt.tcp.flags & dpkt.tcp.TH_ACK):
        opts = dpkt.tcp.parse_opts(pkt.tcp.opts)
        opt_types = tuple([o[0] for o in opts])
        mss = next((int.from_bytes(o[1], 'big') for o in opts if o[0] == 2), None)
        wscale = next((o[1][0] for o in opts if o[0] == 3), None)

        current_signature = (pkt.ip.ttl, pkt.tcp.win, opt_types, mss, wscale)

        if current_signature ==admin_signature:
            tupla = (
                socket.inet_ntoa(pkt.ip.src),
                pkt.tcp.sport,
                socket.inet_ntoa(pkt.ip.dst),
                pkt.tcp.dport
            )
            admin_flows.add(tupla)

# Extract X-Trace header fragments only from flows that match the fingerprint.
fragments = set()
for pkt in packets:
    tupla = (
        socket.inet_ntoa(pkt.ip.src),
        pkt.tcp.sport,
        socket.inet_ntoa(pkt.ip.dst),
        pkt.tcp.dport
    )
    if tupla in admin_flows and pkt.tcp.data:
        try:
            req = dpkt.http.Request(pkt.tcp.data)
            if 'x-trace' in req.headers:
                fragments.add(req.headers['x-trace'])
        except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError):
            pass

# Sort numbered fragments before joining their values into the flag.
fragments = sorted(fragments, key=lambda x: int(x.split('-', 1)[0]))
token = "".join(fragment.split('-', 1)[1] for fragment in fragments)
print(f"netsec{{{token}}}")

    