from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

DATABASE_PATH = ROOT_DIR / "database" / "ada.db"

LOG_FOLDER = ROOT_DIR / "logs"

UPLOAD_FOLDER = ROOT_DIR / "uploads"

RESULT_FOLDER = ROOT_DIR / "results"

ENGINEERING_TERMS_FILE = ROOT_DIR / "data" / "engineering_terms.csv"

ABBREVIATIONS_FILE = ROOT_DIR / "data" / "abbreviations.csv"

TECHNICAL_STANDARDS_FILE = ROOT_DIR / "data" / "technical_standards.csv"

PROJECT_VOCABULARY_FILE = ROOT_DIR / "data" / "project_vocabulary.txt"

OLLAMA_HOST = "http://localhost:11434"

DEFAULT_MODEL = "llama3.2:1b"

EMPLOYEE_CSV_FILE = ROOT_DIR / "data" / "employees.csv"