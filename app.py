"""PromptShield Flask application."""
import csv, io, os
from flask import Flask, Response, jsonify, redirect, render_template, request, url_for, flash
from database import clear_scans, get_scans, init_db, save_scan
from detector import scan_prompt
app=Flask(__name__)
app.config["SECRET_KEY"]=os.environ.get("PROMPTSHIELD_SECRET_KEY","change-this-key-before-deployment")
app.config["MAX_CONTENT_LENGTH"]=32*1024
init_db()
@app.route("/")
def home():
 h=get_scans()
 return render_template("index.html",total_scans=len(h),safe_scans=sum(x["risk_score"]==0 for x in h),suspicious_scans=sum(x["status"] in ("Suspicious","Low Risk") for x in h),high_risk_scans=sum(x["status"] in ("High Risk","Critical Risk") for x in h))
@app.route("/scanner",methods=["GET","POST"])
def scanner():
 result,scanned_prompt,error=None,"",None
 if request.method=="POST":
  scanned_prompt=request.form.get("prompt","").strip()
  if not scanned_prompt:error="Please enter a prompt before scanning."
  elif len(scanned_prompt)>32000:error="Prompt must be 32,000 characters or fewer."
  else:result=scan_prompt(scanned_prompt);save_scan(scanned_prompt,result)
 return render_template("scanner.html",result=result,scanned_prompt=scanned_prompt,error=error)
@app.route("/api/scan",methods=["POST"])
def api_scan():
 data=request.get_json(silent=True) or {}; prompt=data.get("prompt")
 if not isinstance(prompt,str) or not prompt.strip():return jsonify({"error":"JSON body must contain a non-empty string field named prompt."}),400
 if len(prompt)>32000:return jsonify({"error":"Prompt must be 32,000 characters or fewer."}),413
 result=scan_prompt(prompt);save_scan(prompt,result);return jsonify(result)
@app.route("/history")
def history():return render_template("history.html",history=get_scans())
@app.route("/export")
def export_csv():
 out=io.StringIO(newline="");w=csv.writer(out);w.writerow(["ID","Scanned At (UTC)","Prompt","Risk Score","Status","Detected Threats"])
 for s in get_scans():w.writerow([s["id"],s["created_at"],s["prompt"],s["risk_score"],s["status"],", ".join(s["threats"])])
 r=Response("\ufeff"+out.getvalue(),mimetype="text/csv; charset=utf-8");r.headers["Content-Disposition"]="attachment; filename=promptshield_history.csv";return r
@app.route("/clear-history",methods=["POST"])
def clear_history():clear_scans();flash("Scan history cleared.","success");return redirect(url_for("history"))
@app.route("/about")
def about():return render_template("about.html")
@app.errorhandler(413)
def too_large(_):return "Prompt is too large. Please keep it under 32 KB.",413
if __name__=="__main__":app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)),debug=False)
