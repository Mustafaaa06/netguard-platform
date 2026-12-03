import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import Base, engine
from seed import seed_database
from main import app

try:
    Base.metadata.create_all(bind=engine)
    seed_database()
except Exception:
    pass