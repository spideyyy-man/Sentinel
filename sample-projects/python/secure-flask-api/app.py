from flask import Flask
from routes.orders import orders_bp
from routes.diagnostics import diagnostics_bp
from routes.portal import portal_bp

app = Flask(__name__)
app.config.from_object("config.prod")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.register_blueprint(orders_bp)
app.register_blueprint(diagnostics_bp)
app.register_blueprint(portal_bp)


@app.route("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(debug=False)
