from scapy.all import *
ip = IP(src="192.168.56.4", dst="192.168.56.9")

print(ip.show())

syn = TCP(dport=8443, flags="FPU", seq=100)

print(syn.show())

syn_ack = sr1(ip/syn)

theAck = syn_ack.seq + 1

ackPacket = TCP(dport=8443, flags="A", seq=101, ack=theAck)

print(ackPacket.show())

send(ip/ackPacket)

print("\nResponse from send(): ")
print(syn_ack.summary())


print(syn_ack.show())
