
from flask import Flask, request, jsonify

# Server configuration.
PORT=  8080

IP_ADDR= '0.0.0.0'

app=Flask(__name__)

# In-memory note storage and note identifiers.
notepad={}
next_id=0


@app.route('/')
def handle_ROOT():
    """Return a successful response for the root health-check endpoint."""
    return "",200


@app.route('/echo')
def handle_echo():
    """Echo the value of the msg query parameter as JSON."""
    msg= request.args.get('msg')
    return jsonify({'msg': msg})
    

@app.route('/notes', methods=['POST'])
def handle_post_notes():
    """Create a note after validating its JSON request body."""
    if not request.is_json:
        return jsonify({"error": "Unsupported Media Type"}), 415

    data = request.get_json(silent=True)

    if data is None:
        return jsonify({"error": "Malformed JSON"}), 400
    
    text=data.get('text')
    if not isinstance(text,str):
        return jsonify({"error": "Missing or non-string text"}), 400

    # Use the current identifier and increment it for the next note.
    global next_id
    id=next_id
    notepad[next_id] = text
    next_id=next_id+1
    return jsonify({'id': id}),201
    

@app.route('/notes/<int:id>', methods=['GET'])
def handle_get_notes(id):
    """Return a note by identifier."""
    if id not in notepad:
        return jsonify({"error": "Not found"}), 404
    return jsonify({'id': id, 'text': notepad[id]})


@app.route('/notes/<int:id>', methods=['DELETE'])
def handle_delete(id):
    """Delete a note by identifier."""
    if id in notepad:
        del notepad[id]
        
        return "",204
    else:
        return jsonify({"error": "Not found"}), 404


if __name__== '__main__':
    # Start the Flask development server on all network interfaces.
    app.run(host=IP_ADDR, port=PORT)

