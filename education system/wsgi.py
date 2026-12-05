from pathlib import Path
import sys

project_directory = str(Path(__file__).resolve().parent)
if project_directory not in sys.path:
    sys.path.insert(0, project_directory)

from app import app as application
