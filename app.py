from flask import Flask, render_template
from threading import Thread
from scripts.networkscanner import scan_network
from scripts.packet_sniffer import start_sniffer, get_recent_domains

app = Flask(__name__, template_folder="templates")

# Start DNS sniffer in background
Thread(target=start_sniffer, daemon=True).start()

@app.route("/")
def dashboard():
    devices = scan_network()
    results = []
    for device in devices:
        ip = device['ip']
        domains = get_recent_domains(ip)
        results.append({
            "ip": ip,
            "mac": device['mac'],
            "recent_domains": domains
        })
    return render_template("dashboard.html", devices=results)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)