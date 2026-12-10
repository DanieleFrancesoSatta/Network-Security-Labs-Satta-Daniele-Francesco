
from flask import Flask, request, jsonify
import threading
from werkzeug.serving import make_server

# Network ports
PORT_VPN=  8090
PORT_ONION=8080

VPN_IP_ADDR= '0.0.0.0'

ONION_ADDR= "127.0.0.1"

app_VPN=Flask('vpn')

app_ONION=Flask('onion')

# Shared notepad used by both Flask applications.
notepad=""


@app_ONION.route(f"/", methods=['GET'])
def handle_get():
    """Return a successful response from the onion service root endpoint."""
    return "",200


@app_ONION.route('/claim', methods=['POST'])
def handle_post_claim():
    """Store a plain-text proof-of-ownership token submitted to the onion service."""
    try:
        global notepad
        
        token = request.get_data(as_text=True).strip()
        if not token:
            return "Missing Token", 400
        print(f"Token received: {token}")
        notepad=token
        return "",200

    except Exception as e:
        return "Error",400


@app_VPN.route('/claim', methods=['GET'])
def handle_get_claim():
    """Expose the latest onion-service token through the VPN endpoint."""
    global notepad
    try:
        if notepad:
            return notepad, 200
        else:
            return "", 200 

    except Exception as e:
        return "Token not found", 404




def start_server(PORT,IP,app):
    """Create and run a Werkzeug HTTP server."""
    server = make_server(IP, PORT, app, threaded=True)

    print(f"-------- Server listening on {IP}:{PORT}-------------")

    server.serve_forever() 


if __name__== '__main__':
    # Run the onion and VPN web applications in separate daemon threads.
    
    t_VPN=threading.Thread(target=start_server,args=(PORT_VPN,VPN_IP_ADDR,app_VPN),daemon=True)

    t_ONION=threading.Thread(target=start_server, args=(PORT_ONION,ONION_ADDR,app_ONION),daemon=True)

    t_ONION.start()

    t_VPN.start()
    
    t_ONION.join()

    t_VPN.join()

