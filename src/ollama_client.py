import requests

from config.settings import OLLAMA_HOST
print("APP STARTED")
def check_ollama():

    try:

        response = requests.get(
            f"{OLLAMA_HOST}/api/tags",
            timeout=5
        )

        return response.status_code == 200

    except Exception:

        return False