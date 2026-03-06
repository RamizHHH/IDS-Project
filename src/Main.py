from PacketCapture import *
from TrafficAnalyzer import *
from DetectionEngine import *
from AlertSystem import *

class IntrusionDetectionSystem:
    def __init__(self, interface="eth0"):
        self.packet_capture = PacketCapture()
        self.traffic_analyzer = TrafficAnalyzer()
        self.detection_engine = DetectionEngine()
        self.alert_system = AlertSystem()

        self.interface = interface

    def start(self):
        print(f"Starting IDS on Interface: {self.interface}")
        self.packet_capture.start_capture(self.interface)

        while True:
            try:
                packet = self.packet_capture.packet_queue.get(timeout=1)
                features = self.traffic_analyzer.Analyze_Packet(packet)

                if features:
                    threats = self.detection_engine.detect_threats(features)

                    for threat in threats:
                        packet_info = {
                            "Source IP": packet[IP].src,
                            "Destination IP": packet[IP].dst,
                            "Source Port": packet[TCP].sport,
                            "Destination Port": packet[TCP].dport
                        }

                        self.alert_system.generateAlert(threat, packet_info)
            except queue.Empty:
                continue
            except KeyboardInterrupt:
                print("Stopping IDS")
                self.packet_capture.stop()
                break

if __name__ == "__main__":
    ids = IntrusionDetectionSystem()
    ids.start()