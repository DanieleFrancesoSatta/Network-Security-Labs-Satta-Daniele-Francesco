from scapy.all import  rdpcap
from scapy.layers.bluetooth4LE import ( BTLE, BTLE_ADV, BTLE_CONNECT_REQ, BTLE_DATA, BTLE_CTRL
)
from scapy.layers.bluetooth import (EIR_CompleteLocalName, ATT_Handle_Value_Notification)
import re

pcap_path="capture-1.pcap"

sensor_name="ENV-MeetingRoom"

with open(pcap_path, 'rb') as f:

    pkts = rdpcap(pcap_path)
    
    sensor_mac=""

    #Search for the sensor packet
    for pkt in pkts:
        if pkt.haslayer(BTLE):
            if pkt.haslayer(BTLE_ADV):
                name = None

                if pkt.haslayer(EIR_CompleteLocalName):

                    name = pkt[EIR_CompleteLocalName].local_name
                    name= name.decode()

                if name == sensor_name:
                    
                    sensor_mac_address=pkt.AdvA.lower()
                    print(f"found, sensor mac: {sensor_mac_address}")
                    break


access_address=""

#search for the connection request packet to get the access address
for i, pkt in enumerate(pkts):
    if pkt.haslayer(BTLE_CONNECT_REQ):
        conn = pkt[BTLE_CONNECT_REQ]
        if conn.AdvA.lower() in sensor_mac_address:
            print(f"\n[Packet #{i}] CONNECT_IND found:")
            print(f"  InitA (Master) : {conn.InitA}")
            print(f"  AdvA (Sensor) : {conn.AdvA}")
            access_address=conn.AA
            print(f"  Access Address : {access_address}")
            

data={}

#search for the notification packets and extract the data
for i,pkt in enumerate(pkts):
    if (
    pkt.haslayer(BTLE)
    and pkt[BTLE].access_addr == access_address
    and pkt.haslayer(BTLE_DATA)
    and pkt[BTLE_DATA].len > 0
    and not pkt.haslayer(BTLE_CTRL) 
    and pkt.haslayer(ATT_Handle_Value_Notification)
    ):
        notif = pkt[ATT_Handle_Value_Notification]
        
        val = notif.value

        index=val[:2]
                
        text = val[2:]
        data[index]=text
        #print(val.hex(), val)





log_bytes = b"".join(piece for index, piece in sorted(data.items()))

text_log = log_bytes.decode("utf-8", errors="ignore")


rows=text_log.split('\n')

for row in rows:
    if "netsec" in row:
        code= re.search(r'netsec\{[a-zA-Z0-9]+\}',row).group(0)
        print(f"Found code: {code}")


#netsec{bdeacc33c4e54e88aae85612a3edf6b5}