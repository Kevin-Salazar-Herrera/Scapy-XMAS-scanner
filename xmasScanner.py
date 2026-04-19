from scapy.all import *
from datetime import datetime
import sys

date = datetime.now()

xmasTimes = []



logfile = "XMAS-alerts.txt"



def detectXMAS(packet):

	date = datetime.now()

	if packet.haslayer(TCP):
	
		flagsInIt = packet[TCP].flags
		
		if flagsInIt == "FPU":
		
			alert = (f"ALERT! XMAS packet detected from {packet[IP].src} to {packet[IP].dst} during " + str(date) + "\n")

			
			xmasTimes.append(date)
			
			print(alert.strip())
			with open(logfile, "a") as f:
				f.write(alert)
				
			with open("XMAS-Alert-Times.txt", "a") as u:
				u.write(str(xmasTimes[-1]))
				u.write("\n")
				



		


start = input("Wanna start sniffing (y/n)? ")

if start.lower() == "n":
	start = False
	while start == False:
		waiting = input("Waiting for input to start sniffing (Type \"start\" to start sniffing): ")
		if waiting.lower() == "start":
			start = True
		elif waiting.lower() == "stop":
			sys.exit()
		else: 
			continue

print("Sniffer Started: Sniffing for XMAS packets")
sniff(filter = "tcp", prn=detectXMAS, store=0)

