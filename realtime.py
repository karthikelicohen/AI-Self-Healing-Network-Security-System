from scapy.all import sniff
import numpy as np
import tensorflow as tf
import pandas as pd
import pickle
import os

model = tf.keras.models.load_model("intrusion_model.h5")

with open("columns.pkl", "rb") as f:
    columns = pickle.load(f)

with open("scaler.pkl", "rb") as f:
    scaler = pickle.load(f)

def extract_features(packet):
    data = {
        'duration': 0,
        'protocol_type': 'tcp',
        'service': 'http',
        'flag': 'SF',
        'src_bytes': len(packet),
        'dst_bytes': len(packet)
    }
    df = pd.DataFrame([data])
    df = pd.get_dummies(df)

    for col in columns:
        if col not in df.columns:
            df[col] = 0

    df = df[columns]
    df = scaler.transform(df)

    return df

def block_ip(ip):
    command = f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}'
    os.system(command)
    print(f"🚫 Blocked IP: {ip}")

def predict_packet(packet):
    if packet.haslayer("IP"):
        ip = packet["IP"].src
        features = extract_features(packet)
        prediction = model.predict(features)

        if prediction[0][0] > 0.5:
            print(f"⚠️ Attack Detected from {ip}")
            block_ip(ip)
        else:
            print(f"Normal Traffic from {ip}")

sniff(prn=predict_packet, count=20)