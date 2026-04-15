import tensorflow as tf
import numpy as np
import pickle
import random
import time

model = tf.keras.models.load_model("intrusion_model_v2.h5")

with open("scaler_v2.pkl", "rb") as f:
    scaler = pickle.load(f)

def generate_fake_traffic():
    return np.random.rand(1, scaler.mean_.shape[0])

while True:
    data = generate_fake_traffic()
    data = scaler.transform(data)

    prediction = model.predict(data, verbose=0)

    if prediction[0][0] > 0.8:
        print("⚠️ Attack Detected (AI Model)")
    else:
        print("Normal Traffic")

    time.sleep(1)