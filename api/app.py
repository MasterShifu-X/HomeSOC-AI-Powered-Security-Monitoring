from flask import Flask, jsonify, request
from scripts.database import get_latest_analysis, get_analysis_history
import json

app = Flask(__name__)

def format_analysis(record):
    if record is None:
        return None
    
    record["mitre_techniques"] = json.loads(
        record["mitre_techniques"] or "[]"
    )

    record["recommended_actions"] = json.loads(
        record["recommended_actions"] or []
    )

    return record

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "service": "HomeSOC AI Analysis API"
    })

@app.route("/api/latest", methods=["GET"])
def latest_analysis():
    result = get_latest_analysis()

    if not result:
        return jsonify({
            "message": "No analysis available"
        }), 404
    
    return jsonify(format_analysis(result))

@app.route("/api/history", methods=["GET"])
def analysis_history():
    limit = request.args.get("limit", default=50, type=int)

    if limit < 1 or limit > 500:
        return jsonify({
            "error": "Limit must be between 1 and 500"
        }), 400
    
    results = get_analysis_history(limit)

    formatted_results = [
        format_analysis(record) for record in results
    ]

    return jsonify({
        "total": len(formatted_results),
        "results": formatted_results
    })

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
    
