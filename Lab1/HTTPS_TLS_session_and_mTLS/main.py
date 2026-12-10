from flask import Flask, jsonify, request, make_response
import uuid
import threading
import ssl
from werkzeug.serving import make_server

# Listen on every network interface.
host_address ="0.0.0.0"

TLS_SERVER_PORT = 8443

# Store active session tokens in memory.
session= {}

# HTTPS server port.
certificate_authentication_port= 8443

# Mutual TLS server port.
mTSL_Port=8444

# Server certificate and private key used by both HTTPS servers.
cert_path = "server.crt"
key_path = "server.key"

app_main = Flask('main')
app_mtls= Flask('mtsl')


def save_session(user):
    """Create a secure cookie session for the authenticated user."""
    try:
        token = str(uuid.uuid4())
        session[token]=user
        resp= make_response("",200)

        
        resp.set_cookie('session', token, secure=True, httponly=True)
        return resp
    except Exception as e:
        raise (e)
    
@app_main.route('/', methods=['GET'])
def index():
    """Return a successful response for the root endpoint."""
    return "",200

@app_main.route('/login', methods=['POST'])
def login():
    """Validate login credentials and create a session cookie."""
    try:

        data = request.get_json()
        if not data:
            return "",400

        user= data.get('user')
        password= data.get('password')
        if (password == 'netsec'):
            resp= save_session(user)

            return resp
        else:
            return   "",401  
    except Exception as e:
        print(f"Login Error: {e}")
        return "",400


@app_main.route('/me', methods=['GET'])
def getMe():
    """Return the user associated with the session cookie."""
    token = request.cookies.get('session')
    user = session.get(token) if token else None
    if user is None:  
        return "", 401
    return jsonify({"user": user})


def avvia_server(app, host, port, ssl_contesto):
    """Start a Werkzeug HTTPS server and keep it running."""
    server = make_server(host, port, app, ssl_context=ssl_contesto, threaded=True)

    print(f"------------Server Linstening on {host}:{port}----------")

    server.serve_forever() 


@app_mtls.route('/whoami')
def whoami():
    """Return the common name from the verified client certificate."""
    sock = request.environ.get('werkzeug.socket')
    if not sock:
        return "", 500
    
    client_cert =sock.getpeercert()
    if not client_cert:
        return "", 401

    # Extract commonName from the distinguished-name fields of the certificate.
    client_cn = dict(x[0] for x in client_cert['subject'])['commonName']
    return client_cn, 200



if __name__ == '__main__':
    # Configure the standard TLS server on port 8443.
    context8433= ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context8433.load_cert_chain(certfile=cert_path,keyfile=key_path)

    # Configure a separate TLS context for mutual TLS on port 8444.
    context8444 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context8444.load_cert_chain(certfile=cert_path, keyfile=key_path)

    # Require and verify a client certificate signed by the configured CA.
    context8444.verify_mode = ssl.CERT_REQUIRED 
    context8444.load_verify_locations(cafile="ca.crt") 

    # Run both Flask applications in daemon threads.
    thread_8443 = threading.Thread(target=avvia_server, args=(app_main, host_address, certificate_authentication_port, context8433),daemon=True)
    
    thread_8444 = threading.Thread(target=avvia_server, args=(app_mtls, host_address, mTSL_Port, context8444),daemon=True)

    thread_8443.start()
    thread_8444.start()

    thread_8443.join()
    thread_8444.join()