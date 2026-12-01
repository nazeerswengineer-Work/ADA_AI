import pandas as pd

from config.settings import ENGINEERING_TERMS_FILE

def load_engineering_terms():

    try:

        df = pd.read_csv(
            ENGINEERING_TERMS_FILE
        )

        return df

    except Exception:

        return pd.DataFrame()