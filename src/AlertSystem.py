import logging
import json
from datetime import datetime

class AlertSystem:
    def __init__(self, log_file="ids_alert.log"):
        self.logger = logging.getLogger("ids_alerts")
        self.logger.setLevel(logging.INFO)

        handler = logging.FileHandler(log_file)
        formatter = logging.Formatter(
            "%(asctime)s - %(levelname)s - %(message)s"
        )

        handler.setFormatter(formatter)
        self.logger.addHandler(handler)

    def generateAlert(self, threat, packet_info):
        alert = {
            'timestamp': datetime.now().isoformat(),
            'threat_type': threat["Type"],
            'source_ip': packet_info.get('source_ip'),
            'destination_ip': packet_info.get('destination_ip'),
            'confidence': threat.get('confidence', 0.0),
            'details': threat
        }
        
        self.logger.warning(json.dumps(alert))

        if threat['confidence'] > 0.8:
            self.logger.critical(
                f"High Confidence Threat Detected: {json.dumps(alert)}"
            )