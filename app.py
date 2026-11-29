"""
PrivateVote — Flask web app.

Run:
    pip install -r requirements.txt
    python app.py
Then open http://127.0.0.1:5000
"""
from flask import Flask, render_template

app = Flask(__name__)

# (endpoint, label in the menu)
NAV = [
    ("home", "Home"),
    ("lab", "Crypto Lab"),
    ("vote", "Vote"),
    ("results", "Results Board"),
    ("ai", "AI Monitor"),
    ("about", "About"),
]


@app.context_processor
def inject_nav():
    return {"nav": NAV}


@app.route("/")
def home():
    return render_template("index.html", active="home")


@app.route("/lab")
def lab():
    return render_template("lab.html", active="lab")


@app.route("/vote")
def vote():
    return render_template("vote.html", active="vote")


@app.route("/results")
def results():
    return render_template("results.html", active="results")


@app.route("/ai")
def ai():
    return render_template("ai.html", active="ai")


@app.route("/about")
def about():
    return render_template("about.html", active="about")


if __name__ == "__main__":
    app.run(debug=True)
