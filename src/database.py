import sqlite3
from pathlib import Path

from config.settings import DATABASE_PATH

def initialize_database():

    Path(DATABASE_PATH).parent.mkdir(
        parents=True,
        exist_ok=True
    )

    conn = sqlite3.connect(DATABASE_PATH)

    cursor = conn.cursor()


    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS system_info(
            id INTEGER PRIMARY KEY,
            created_on TEXT
        )
        """
    )

    conn.commit()

    import logging

    LOGGER = logging.getLogger(__name__)

    LOGGER.info("Database initialized successfully")

    conn.close()    