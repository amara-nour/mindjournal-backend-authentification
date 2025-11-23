import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "ma_cle_par_defaut")
    SQLALCHEMY_DATABASE_URI ="sqlite:///db.sqlite3"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "jwt_secret_par_defaut")
    JWT_ACCESS_TOKEN_EXPIRES = 3600      # 1h
    JWT_REFRESH_TOKEN_EXPIRES = 86400    # 1 jour