from sklearn.ensemble import IsolationForest
import numpy as np

class DetectionEngine:
    def __init__(self):
        self.anomaly_detector = IsolationForest(
            contamination=0.1,
            random_state=42
        )
        self.signature_rules = self.load_signature_rules()
        self.training_data = []

    def load_signature_rules(self):
        return {
            "Syn Flood":{
                "Condition": lambda features:(
                    features["TCP Flags"] == 2 and features["Packet Rate"] > 100
                )
            },
            "Port Scan": {
                "Condition": lambda features:(
                    features["Packet Size"] < 100 and features["Packet Rate"] > 50
                )
            }
        }
    
    def train_anomaly_detector(self, normal_traffic_data):
        self.anomaly_detector.fit(normal_traffic_data)
    
    def detect_threats(self, features):
        threats = []

        for rule_name, rule in self.signature_rules.items():
            if rule["Condition"](features):
                threats.append({
                    "Type": "Signature",
                    "Rule": rule_name,
                    "Confidence": 1.0
                })
        
        feature_vector = np.array([[
            features["Packet Size"],
            features["Packet Rate"],
            features["Byte Rate"]
        ]])

        anomaly_score = self.anomaly_detector.score_samples(feature_vector)[0]
        if anomaly_score < -0.5:
            threats.append({
                "Type": "Anomaly",
                "Score": anomaly_score,
                "Confidence": min(1.0, abs(anomaly_score))
            })

        return threats