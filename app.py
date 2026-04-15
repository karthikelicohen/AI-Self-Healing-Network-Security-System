from flask import Flask, render_template_string, jsonify, request
import threading
from scapy.all import sniff
import tensorflow as tf
import numpy as np
import pickle
import webbrowser
import requests
import os
import socket

app = Flask(__name__)

models = {
    "v1": ("intrusion_model.h5", "scaler.pkl"),
    "v2": ("intrusion_model_v2.h5", "scaler_v2.pkl"),
    "v3": ("intrusion_model_v3.h5", "scaler_v3.pkl")
}

current_model = "v3"
model = tf.keras.models.load_model(models[current_model][0])

with open(models[current_model][1], "rb") as f:
    scaler = pickle.load(f)

logs = []
locations = []
blocked_ips = []
blocked_set = set()
ip_counter = {}

attack_count = 0
normal_count = 0
attack_history = []
normal_history = []

my_ip = socket.gethostbyname(socket.gethostname())

def is_safe_ip(ip):
    if ip == my_ip:
        return True
    if ip.startswith("127.") or ip.startswith("192.168") or ip.startswith("10.") or ip.startswith("172."):
        return True
    return False

def load_model_version(version):
    global model, scaler, current_model
    current_model = version
    model = tf.keras.models.load_model(models[version][0])
    with open(models[version][1], "rb") as f:
        scaler = pickle.load(f)

def get_location(ip):
    try:
        res = requests.get(f"http://ip-api.com/json/{ip}").json()
        return res.get("lat",0), res.get("lon",0), res.get("city","")
    except:
        return 0,0,"Unknown"

def block_ip(ip):
    try:
        os.system(f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}')
        print(f"🚫 Blocked IP: {ip}")
    except:
        pass

def unblock_ip(ip):
    try:
        os.system(f'netsh advfirewall firewall delete rule name="Block {ip}"')
        print(f"🔓 Unblocked IP: {ip}")
    except:
        pass

def extract_features(packet):
    features = np.zeros((1, scaler.mean_.shape[0]))
    try:
        if packet.haslayer("IP"):
            features[0][0] = len(packet)
            features[0][1] = packet["IP"].ttl
            features[0][2] = packet["IP"].len
    except:
        pass
    return scaler.transform(features)

def process_packet(packet):
    global attack_count, normal_count

    try:
        if packet.haslayer("IP"):
            ip = packet["IP"].src

            if is_safe_ip(ip):
                return

            lat, lon, city = get_location(ip)

            data = extract_features(packet)
            prediction = model.predict(data, verbose=0)

            if prediction[0][0] > 0.8:
                logs.append({"msg": f"⚠️ {ip} ({city})", "type": "attack"})
                attack_count += 1

                ip_counter[ip] = ip_counter.get(ip, 0) + 1

                if ip_counter[ip] >= 5 and ip not in blocked_set:
                    block_ip(ip)
                    blocked_set.add(ip)
                    blocked_ips.append(ip)

                locations.append({"lat": lat, "lon": lon, "type": "attack"})

            else:
                logs.append({"msg": f"Normal {ip} ({city})", "type": "normal"})
                normal_count += 1

            attack_history.append(attack_count)
            normal_history.append(normal_count)

            if len(attack_history) > 20:
                attack_history.pop(0)
                normal_history.pop(0)

            if len(locations) > 20:
                locations.pop(0)

            if len(logs) > 20:
                logs.pop(0)

    except:
        pass

def sniff_packets():
    sniff(prn=process_packet, store=0)

def start_sniff():
    threading.Thread(target=sniff_packets, daemon=True).start()

@app.before_request
def start_once():
    if not hasattr(app, "started"):
        app.started = True
        start_sniff()

@app.route("/switch", methods=["POST"])
def switch():
    version = request.json["version"]
    load_model_version(version)
    return "ok"

@app.route("/unblock", methods=["POST"])
def unblock():
    ip = request.json["ip"]
    if ip in blocked_set:
        unblock_ip(ip)
        blocked_set.remove(ip)
        blocked_ips.remove(ip)
    return "ok"

@app.route("/data")
def data():
    return jsonify({
        "attack": attack_count,
        "normal": normal_count,
        "logs": logs,
        "locations": locations,
        "attack_history": attack_history,
        "normal_history": normal_history,
        "blocked": blocked_ips,
        "model": current_model
    })

@app.route("/")
def home():
    return render_template_string("""
<html>
<head>
<title>Final AI Security System</title>

<link rel="stylesheet" href="https://unpkg.com/leaflet/dist/leaflet.css"/>
<script src="https://unpkg.com/leaflet/dist/leaflet.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>

<style>
body { background:#0f172a; color:white; font-family:Arial; text-align:center; }
#map { height:300px; margin:20px; }
.card { background:#1e293b; padding:20px; margin:10px; border-radius:10px; display:inline-block; }
.attack { background:#dc2626; padding:10px; margin:5px; }
.normal { background:#16a34a; padding:10px; margin:5px; }
.blocked { background:#f97316; padding:10px; margin:5px; }
button { margin-left:10px; }
</style>

</head>
<body>

<h1>🚀 FINAL AI SELF-HEALING SYSTEM</h1>

<select onchange="switchModel(this.value)">
<option value="v1">Model V1</option>
<option value="v2">Model V2</option>
<option value="v3" selected>Model V3</option>
</select>

<h2>Current Model: <span id="model">v3</span></h2>

<div>
<div class="card">⚠️ Attacks: <span id="attack">0</span></div>
<div class="card">✅ Normal: <span id="normal">0</span></div>
</div>

<div id="map"></div>

<canvas id="barChart"></canvas>
<canvas id="lineChart"></canvas>

<h2>🚫 Blocked IPs</h2>
<div id="blocked"></div>

<h2>Logs</h2>
<div id="logs"></div>

<script>
var map = L.map('map').setView([20,0],2);
L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png').addTo(map);

let markers=[];

let barChart = new Chart(document.getElementById('barChart'), {
    type:'bar',
    data:{ labels:['Attack','Normal'], datasets:[{data:[0,0]}] }
});

let lineChart = new Chart(document.getElementById('lineChart'), {
    type:'line',
    data:{ labels:[], datasets:[
        {label:'Attack', data:[]},
        {label:'Normal', data:[]}
    ]}
});

function switchModel(v){
    fetch('/switch',{
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({version:v})
    });
}

function unblockIP(ip){
    fetch('/unblock',{
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({ip:ip})
    });
}

function update(){
    fetch('/data')
    .then(res=>res.json())
    .then(data=>{

        document.getElementById("attack").innerText=data.attack;
        document.getElementById("normal").innerText=data.normal;
        document.getElementById("model").innerText=data.model;

        barChart.data.datasets[0].data=[data.attack,data.normal];
        barChart.update();

        lineChart.data.labels=data.attack_history.map((_,i)=>i);
        lineChart.data.datasets[0].data=data.attack_history;
        lineChart.data.datasets[1].data=data.normal_history;
        lineChart.update();

        markers.forEach(m=>map.removeLayer(m));
        markers=[];

        data.locations.forEach(loc=>{
            let color=loc.type==="attack"?"red":"green";
            let m=L.circleMarker([loc.lat,loc.lon],{color:color}).addTo(map);
            markers.push(m);
        });

        let blockedHTML="";
        data.blocked.forEach(ip=>{
            blockedHTML += `<div class="blocked">🚫 ${ip} <button onclick="unblockIP('${ip}')">Unblock</button></div>`;
        });
        document.getElementById("blocked").innerHTML=blockedHTML;

        let logsHTML="";
        data.logs.forEach(l=>{
            logsHTML += `<div class="${l.type}">${l.msg}</div>`;
        });
        document.getElementById("logs").innerHTML=logsHTML;

    });
}

setInterval(update,2000);
</script>

</body>
</html>
""")

def open_browser():
    webbrowser.open("http://127.0.0.1:5000/")

if __name__ == "__main__":
    threading.Timer(2, open_browser).start()
    app.run(debug=False)