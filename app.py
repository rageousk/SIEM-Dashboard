from flask import Flask
from routes.ingest import ingest_bp
from routes.query import query_bp
from routes.incidents import incidents_bp

app = Flask(__name__)

app.register_blueprint(ingest_bp, url_prefix="/api/ingest")
app.register_blueprint(query_bp, url_prefix="/api/query")
app.register_blueprint(incidents_bp, url_prefix="/api/incidents")

@app.route("/")
def home():
    return {"status": "SIEM backend running"}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
