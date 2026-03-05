from scapy.all import sniff, IP, TCP
from collections import defaultdict
import threading
import queue

class TrafficAnalyzer:

    def __init__(self):
        self.connections = defaultdict(list)
        self.flow_stats = defaultdict(lambda:{
            "Packet Count": 0,
            "Byte Count": 0,
            "Start Time": None,
            "Last Time": None
        })
    
    def Analyze_Packet(self, packet):
        if IP in packet and TCP in packet:
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst
            port_src = packet[TCP].sport
            port_dst = packet[TCP].dport

            flow_key = (ip_src, ip_dst, port_src, port_dst)

            stats = self.flow_stats[flow_key]
            stats["Packet Count"] += 1
            stats["Byte Count"] += len(packet)
            current_time = packet.time

            if not stats["Start Time"]:
                stats["Start Time"] = current_time
            stats["Last Time"] = current_time

            return self.extract_features(packet, stats)
        
    def extract_features(self, packet, stats):
        return{
            "Packet Size": len(packet),
            "Flow Duration": stats["Last Time"] - stats["Start Time"],
            "Packet Rate": stats["Packet Count"] / (stats["Last Time"] - stats["Start Time"]),
            "Byte Rate": stats["Byte Count"] / (stats["Last Time"] - stats["Start Time"]),
            "TCP Flags": packet[TCP].flags,
            "Window Size": packet[TCP].window
        }