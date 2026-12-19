"""Starts the program. Run: python main.py   (same as: streamlit run app.py)

The whole program is the Streamlit web app in app.py. This file only launches it.
"""
import os
import sys

from streamlit.web import cli


def main():
    """Run `streamlit run app.py` from the folder of this file."""
    here = os.path.dirname(os.path.abspath(__file__))
    sys.argv = ["streamlit", "run", os.path.join(here, "app.py")]   # same as typing the command
    sys.exit(cli.main())


if __name__ == "__main__":
    main()
