from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from app.config import Config

db = SQLAlchemy()
bcrypt = Bcrypt()

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    db.init_app(app)
    bcrypt.init_app(app)

    # Importer les routes après l'initialisation
    from app.routes import main
    app.register_blueprint(main)

    print("Base utilisée:", app.config["SQLALCHEMY_DATABASE_URI"])

    return app
