from flask import Flask, request, send_file, render_template_string
import struct, zlib
from io import BytesIO

app = Flask(__name__)

# Load index.html from templates folder instead of inline string
from flask import render_template

# Ensure you create templates/index.html separately

def read_chunks(data):
    pos = 8
    while pos < len(data):
        length = struct.unpack('>I', data[pos:pos+4])[0]
        ctype = data[pos+4:pos+8]
        cdata = data[pos+8:pos+8+length]
        crc = data[pos+8+length:pos+12+length]
        yield (ctype, cdata, length, crc)
        pos += 12 + length


def encode_png(png_bytes, fake_w, fake_h):
    sig = png_bytes[:8]
    out = bytearray(sig)
    it = read_chunks(png_bytes)
    real_w = real_h = None

    for ctype, cdata, length, crc in it:
        if ctype == b'IHDR':
            real_w = struct.unpack('>I', cdata[0:4])[0]
            real_h = struct.unpack('>I', cdata[4:8])[0]
            new_data = bytearray(cdata)
            new_data[0:4] = struct.pack('>I', fake_w)
            new_data[4:8] = struct.pack('>I', fake_h)
            out += struct.pack('>I', len(new_data)) + ctype + new_data + struct.pack('>I', zlib.crc32(ctype + new_data))
        else:
            out += struct.pack('>I', length) + ctype + cdata + crc

    payload = struct.pack('>II', real_w, real_h)
    crc = struct.pack('>I', zlib.crc32(b'srST' + payload))
    out = out[:-12] + struct.pack('>I', len(payload)) + b'srST' + payload + crc + out[-12:]
    return bytes(out)


def decode_png(png_bytes):
    sig = png_bytes[:8]
    chunks = list(read_chunks(png_bytes))

    real_w = real_h = None
    for ctype, cdata, length, crc in chunks:
        if ctype == b'srST':
            real_w, real_h = struct.unpack('>II', cdata)

    if real_w is None:
        return None

    out = bytearray(sig)
    for ctype, cdata, length, crc in chunks:
        if ctype == b'IHDR':
            new_data = bytearray(cdata)
            new_data[0:4] = struct.pack('>I', real_w)
            new_data[4:8] = struct.pack('>I', real_h)
            out += struct.pack('>I', len(new_data)) + ctype + new_data + struct.pack('>I', zlib.crc32(ctype + new_data))
        else:
            if ctype == b'srST':
                continue
            out += struct.pack('>I', length) + ctype + cdata + crc
    return bytes(out)


@app.route('/')
def index():
    return render_template('index.html')

@app.route('/encode', methods=['POST'])
def route_encode():
    f = request.files['file'].read()
    fake_w = int(request.form['cw2'])
    fake_h = int(request.form['ch2'])
    result = encode_png(f, fake_w, fake_h)
    return send_file(BytesIO(result), mimetype='image/png', download_name='redacted.png')

@app.route('/decode', methods=['POST'])
def route_decode():
    f = request.files['file'].read()
    result = decode_png(f)
    if result is None:
        return "No srST chunk found (not redacted)", 400
    return send_file(BytesIO(result), mimetype='image/png', download_name='restored.png')


if __name__ == '__main__':
    app.run(debug=True)
