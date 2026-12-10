import hashlib


# Minimal ASGI HTTP application for testing HTTP/1.1, HTTP/2, and HTTP/3.
async def app(scope, receive, send):
    # Ignore non-HTTP ASGI lifecycle and connection events.
    if scope["type"] != "http":
        return

    # Read the request method, path, and negotiated protocol version.
    method = scope["method"]
    path = scope["path"]
    version = str(scope.get("http_version", "1.1"))

    # GET /: return a plain-text health-check response.
    if method == "GET" and path == "/":
        await send({
            "type": "http.response.start",
            "status": 200,
            "headers": [(b"content-type", b"text/plain")],
        })
        await send({"type": "http.response.body", "body": b"OK\n"})
        return

    # GET /proto: report the HTTP protocol used by the current request.
    if method == "GET" and path == "/proto":
        if version.startswith("3"):
            body = b"HTTP/3"
        elif version.startswith("2"):
            body = b"HTTP/2"
        else:
            body = b"HTTP/1.1"

        # Send the response status and content type.
        await send({
            "type": "http.response.start",
            "status": 200,
            "headers": [(b"content-type", b"text/plain")],
        })
        await send({"type": "http.response.body", "body": body})
        return

    # POST /hash: collect the complete request body.
    if method == "POST" and path=="/hash":
        more_body=True
        body=b""
        while more_body:
            message = await receive()
            body += message.get('body', b'')
            more_body = message.get('more_body', False)

        # Calculate a hexadecimal SHA-256 digest for the received bytes.
        body_hashed= hashlib.sha256(body).hexdigest().encode()

        # Log the original request body and the resulting digest.
        print(f"Recived message: {body}")
        print(f"Hashed and sent message: {body_hashed}")

        # Return the SHA-256 digest as the response body.
        await send({
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"text/plain")],
                })
        await send({"type": "http.response.body", "body": body_hashed})