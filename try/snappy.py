# Decodes one block of the Snappy format: snappy.py IN OUT
import sys
d = open(sys.argv[1], 'rb').read(); o = bytearray(); i = s = n = 0
while True:
    b = d[i]; i += 1; n |= (b & 127) << s; s += 7
    if b < 128: break
while i < len(d):
    t = d[i]; i += 1; k = t & 3
    if k == 0:
        l = t >> 2
        if l >= 60: c = l - 59; l = int.from_bytes(d[i:i + c], 'little'); i += c
        o += d[i:i + l + 1]; i += l + 1
        continue
    if k == 1: l = (t >> 2 & 7) + 4; f = (t >> 5) << 8 | d[i]; i += 1
    else: c = 2 if k == 2 else 4; l = (t >> 2) + 1; f = int.from_bytes(d[i:i + c], 'little'); i += c
    for _ in range(l): o.append(o[-f])
assert len(o) == n
open(sys.argv[2], 'wb').write(o)
