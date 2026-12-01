from src.ollama_client import check_ollama

def run_health_check():

    result = {
        "ollama_server": check_ollama()
    }

    return result