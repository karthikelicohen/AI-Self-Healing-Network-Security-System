import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense
import pickle

data = pd.read_csv("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")

data.columns = data.columns.str.strip()

data = data.replace([np.inf, -np.inf], np.nan)
data = data.dropna()

data['Label'] = data['Label'].apply(lambda x: 0 if x == 'BENIGN' else 1)

X = data.drop('Label', axis=1)
y = data['Label']

X = X.select_dtypes(include=[np.number])

scaler = StandardScaler()
X = scaler.fit_transform(X)

with open("scaler_v2.pkl", "wb") as f:
    pickle.dump(scaler, f)

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2)

model = Sequential([
    Dense(128, activation='relu', input_shape=(X.shape[1],)),
    Dense(64, activation='relu'),
    Dense(1, activation='sigmoid')
])

model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])

model.fit(X_train, y_train, epochs=5, batch_size=256)

loss, acc = model.evaluate(X_test, y_test)
print("Accuracy:", acc)

model.save("intrusion_model_v2.h5")