import struct

p = r'C:\Users\James\AppData\Local\Temp\q3probe\btf_vmlinux'
data = open(p, 'rb').read()
magic, version, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from('<HBBIIIII', data, 0)
assert magic == 0xeb9f, hex(magic)
print(f'btf version={version} hdr_len={hdr_len} types={type_len} strs={str_len}')
types = data[hdr_len + type_off: hdr_len + type_off + type_len]
strs = data[hdr_len + str_off: hdr_len + str_off + str_len]

def s(off):
    end = strs.find(b'\0', off)
    return strs[off:end].decode('utf-8', 'replace')

extra = {
    1: 4, 2: 0, 3: 12, 4: None, 5: None, 6: None, 7: 0, 8: 0, 9: 0,
    10: 0, 11: 0, 12: 0, 13: None, 14: 4, 15: None, 16: 0, 17: 4,
    18: 0, 19: None,
}
kind_names = {1:'INT',2:'PTR',3:'ARRAY',4:'STRUCT',5:'UNION',6:'ENUM',7:'FWD',
              8:'TYPEDEF',9:'VOLATILE',10:'CONST',11:'RESTRICT',12:'FUNC',
              13:'FUNC_PROTO',14:'VAR',15:'DATASEC',16:'FLOAT',17:'DECL_TAG',
              18:'TYPE_TAG',19:'ENUM64'}

off = 0
tid = 1
found = {}
while off < len(types):
    name_off, info, size_type = struct.unpack_from('<III', types, off)
    kind = (info >> 24) & 0x1f
    vlen = info & 0xffff
    kflag = info >> 31
    name = s(name_off) if name_off else ''
    body = off + 12
    nxt = None
    if kind == 4 or kind == 5:
        nxt = body + 12 * vlen
        if name == 'cred' and kind == 4:
            print(f'\nstruct cred: id={tid} size={size_type} vlen={vlen} kflag={kflag}')
            for i in range(vlen):
                m_name, m_type, m_off = struct.unpack_from('<III', types, body + 12*i)
                print(f'  {s(m_name) or "<anon>":24s} type={m_type:<6d} bitoff={m_off:<5d} byteoff={m_off//8}')
    elif kind == 3:
        nxt = body + 12
    elif kind == 6:
        nxt = body + 8 * vlen
    elif kind == 13:
        nxt = body + 8 * vlen
    elif kind == 15:
        nxt = body + 12 * vlen
    elif kind == 19:
        nxt = body + 12 * vlen
    else:
        nxt = body + extra.get(kind, 0)
    if nxt is None:
        print('unknown kind', kind, 'at type', tid)
        break
    off = nxt
    tid += 1
print('\ntypes parsed:', tid - 1)
