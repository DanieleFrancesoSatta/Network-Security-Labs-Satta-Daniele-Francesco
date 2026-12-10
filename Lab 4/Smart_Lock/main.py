
import threading

import socket
import zlib
IP_ADDRESS = "0.0.0.0"

PORT = 9101

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

COUNTER   = 0x0454 


handle_command =0x002d 

OPCODE = 0x01 # opcode= first byte of frame commando XOR first byte of success status frame--> 0x98 XOR 0x99 = 0x01

    

def create_key():
    ciphertext = bytes.fromhex("9840e51ab4945d8cd40b0b") #from write request packet with handle 0x002d

    counter = 0x0353  #from a packet of the same connection                     
    challenge = bytes.fromhex("9d94e4c4") #from a packet of the same connection
             

    body = bytes([OPCODE]) + counter.to_bytes(2, "little") + challenge
    body += (zlib.crc32(body) & 0xFFFFFFFF).to_bytes(4, "little")  #add the CRC32 checksum to the body

    return xor(ciphertext, body)

def create_frame(challenge_hex):
    global COUNTER

    ctr = COUNTER
    COUNTER += 1

    challenge = bytes.fromhex(challenge_hex)
    body = bytes([OPCODE]) + ctr.to_bytes(2, "little") + challenge #add the opcode, counter and challenge to the body
    body += (zlib.crc32(body) & 0xFFFFFFFF).to_bytes(4, "little") #add the CRC32 checksum to the body
    key = create_key() #create the key using the create_key function

    frame = xor(body, key) # i use the key to create the frame
    return frame.hex()

def handle_client(connection):
    buffer = b""
    
    with connection:
        while True:
            data = connection.recv(1024)
            if not data:
                break
            buffer += data
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                line = raw.decode(errors="replace").strip()
                if not line:
                    continue
                print("<-", line)

                parts = line.split()
                if len(parts) < 3 or parts[0] != "NOTIFY": 
                    continue

                
                frame = create_frame(parts[2]) #parts[2] is the challenge received from the client  

                reply = f"WRITE 0x{handle_command:04x} {frame}\n"

                connection.sendall(reply.encode()) 
                
                print("->", reply.strip())




def connect_server():
    try:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((IP_ADDRESS, PORT))
        server.listen(5)
        return server
    except Exception as e:
        print(f"Connection error: {e}")
        raise Exception(f"Connection error: {e}")



def start_server():
    threads=[]
    

    try:
        try:

            server = connect_server()
            while True:
                connection, client_address = server.accept()
                thread=threading.Thread(target=handle_client, args=(connection,))
                threads.append(thread)
                print(f"Connection from: {client_address}")
                thread.start()


        except Exception as e:
            print(f"Connection error: {e}")


    except KeyboardInterrupt:
        connection.close()
        print("Server closed")
    finally:
        connection.close()

if __name__ == "__main__":
    start_server()



#netsec{cr32_1s_n0t_4_m4c_33fc645e}