
import serial
import os
import subprocess
import signal
import datetime
import struct
import time

ser = serial.Serial("/dev/ttyUSB0", 115200)

filename = "capture_%s.pcap" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

print("Creating capture file: %s" % filename)
f = open(filename, 'wb')

print("Starting Wireshark")
cmd = "tail -f -c +0 " + filename + " | wireshark -k -i -"
p = subprocess.Popen(cmd, stdout=subprocess.PIPE, shell=True, preexec_fn=os.setsid)

def write_hex(f, hex_string):
    data = bytes.fromhex(hex_string)
    data = bytes.fromhex("0000080000000000") + data

    # PCAP packet header
    timestamp = time.time()
    ts_sec = int(timestamp)
    ts_usec = int((timestamp - ts_sec) * 1000000)

    packet_header = struct.pack(
        '<IIII',
        ts_sec,
        ts_usec,
        len(data),
        len(data)
    )

    f.write(packet_header)
    f.write(data)
    f.flush()

# PCAP file header
header = 'd4c3b2a1' + '0200' + '0400' + '00000000' + '00000000' + 'ffff0000' + '7f000000'
f.write(bytes.fromhex(header))

print("Waiting for packets...")
try:
    while True:
        line = ser.readline().decode('utf-8', errors='replace').strip()
        if line.startswith("WIFI_PKT_DATA:"):
            data = line.split(":", 1)[1].strip()
            write_hex(f, data)
        else:
            print(line)

except KeyboardInterrupt:
    print("Stopping Wireshark...")
    os.killpg(os.getpgid(p.pid), signal.SIGTERM)

f.close()
ser.close()
print("Done")
