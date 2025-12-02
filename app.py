from flask import Flask, request, send_file, render_template
from io import BytesIO
import zlib
import struct

# ---------------------------
# Flask Routes
# ---------------------------
app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/encode', methods=['POST'])
def encode_route():
    f = request.files['file']
    original = f.read()
    cx = int(request.form.get('crop_x',0))
    cy = int(request.form.get('crop_y',0))
    cw = int(request.form.get('crop_w',1))
    ch = int(request.form.get('crop_h',1))
    out = encode_png(original, cx, cy, cw, ch)
    return send_file(BytesIO(out), mimetype='image/png', download_name='redacted.png')

@app.route('/decode', methods=['POST'])
def decode_route():
    f = request.files['file']
    png = f.read()
    out = decode_png(png)
    if not out:
        return 'No srST chunk found', 400
    return send_file(BytesIO(out), mimetype='image/png', download_name='restored.png')

# ---------------------------
# Pure IHDR manipulation version
# ---------------------------

def find_chunk(png, name):
    pos = 8
    while pos < len(png):
        length = int.from_bytes(png[pos:pos+4], 'big')
        ctype = png[pos+4:pos+8]
        if ctype == name:
            return pos, length
        pos += 12 + length
    return None, None


def replace_ihdr_size(png, new_w, new_h):
    pos, length = find_chunk(png, b'IHDR')
    if pos is None:
        raise ValueError('IHDR not found')
    # IHDR data segment
    start = pos+8
    data = bytearray(png[start:start+length])
    # replace width + height
    data[0:4] = new_w.to_bytes(4,'big')
    data[4:8] = new_h.to_bytes(4,'big')
    # recompute CRC
    crc = zlib.crc32(b'IHDR' + data) & 0xffffffff
    # rebuild full IHDR chunk correctly
    ihdr_len = length.to_bytes(4,'big')
    ihdr_type = b'IHDR'
    crc_bytes = struct.pack('>I', crc)
    ihdr_chunk = ihdr_len + ihdr_type + data + crc_bytes
    # replace original IHDR chunk
    end = pos + 12 + length
    return png[:pos] + ihdr_chunk + png[end:]


def inject_srST(png, payload):
    pos, _ = find_chunk(png, b'IEND')
    if pos is None: raise ValueError('IEND not found')
    length = len(payload).to_bytes(4,'big')
    ctype = b'srST'
    crc = struct.pack('>I', zlib.crc32(ctype+payload) & 0xffffffff)
    chunk = length + ctype + payload + crc
    return png[:pos] + chunk + png[pos:]


def extract_srST(png):
    pos = 8
    while pos < len(png):
        length = int.from_bytes(png[pos:pos+4],'big')
        ctype = png[pos+4:pos+8]
        data = png[pos+8:pos+8+length]
        if ctype == b'srST': return data
        pos += 12 + length
    return None


def encode_png(original, crop_x, crop_y, crop_w, crop_h):
    # store original width/height extracted from IHDR
    pos, length = find_chunk(original, b'IHDR')
    ow = int.from_bytes(original[pos+8:pos+12],'big')
    oh = int.from_bytes(original[pos+12:pos+16],'big')

    # clamp crop
    crop_x = max(0,crop_x); crop_y=max(0,crop_y)
    crop_w = max(1,crop_w); crop_h=max(1,crop_h)
    if crop_x+crop_w>ow: crop_w = ow-crop_x
    if crop_y+crop_h>oh: crop_h = oh-crop_y

    # replace IHDR size only
    hacked = replace_ihdr_size(original, crop_w, crop_h)

    # embed metadata + original PNG
    meta = f"{ow},{oh},{crop_x},{crop_y}".encode()
    payload = len(meta).to_bytes(2,'big') + meta + zlib.compress(original)
    final = inject_srST(hacked, payload)
    return final


def decode_png(png):
    payload = extract_srST(png)
    if not payload: return None
    meta_len = int.from_bytes(payload[:2],'big')
    return zlib.decompress(payload[2+meta_len:])


if __name__ == '__main__':
    app.run(debug=True)
