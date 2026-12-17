import os
import sys
import uvicorn

if getattr(sys, "frozen", False):
    BASE_DIR = sys._MEIPASS
    os.chdir(os.path.dirname(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

sys.path.insert(0, BASE_DIR)

if __name__ == "__main__":
    host = os.getenv("CRIT_HOST", "0.0.0.0")
    port = int(os.getenv("CRIT_PORT", "8000"))
    uvicorn.run("app.main:app", host=host, port=port, log_level="info")
