from flask import Flask

app = Flask(__name__)

@app.route("/")
def index():
    return "Vulnerable PQCheck demo target"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
