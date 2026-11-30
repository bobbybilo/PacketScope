import struct,ipaddress
def parse(packet):
    if len(packet)<20 or packet[0]>>4!=4: raise ValueError('Invalid IPv4 header')
    ihl=(packet[0]&15)*4; total=struct.unpack_from('!H',packet,2)[0]
    if ihl<20 or total<ihl or len(packet)<total: raise ValueError('Truncated or invalid packet')
    return {'source':str(ipaddress.IPv4Address(packet[12:16])),'destination':str(ipaddress.IPv4Address(packet[16:20])),'protocol':packet[9],'length':total}
def demo():
    p=bytes.fromhex('450000140000000040110000c0000201c6336402'); result=parse(p); assert result['source']=='192.0.2.1'; print(result)

if __name__ == "__main__":
    demo()
