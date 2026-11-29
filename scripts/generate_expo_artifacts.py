# -*- coding: utf-8 -*-
"""
ScamShield Graph — Project Expo Master Documentation & PDF Generator
Compiles:
1. Publication-Quality Academic / Project Expo PDF Document
2. Master Markdown Project Dossier with Complete Source Code Repository
"""

import os
import sys
import subprocess
from pathlib import Path

ROOT_DIR = Path(r"C:\Users\AITHA VENKATA SAI\OneDrive\Desktop\2")
DESKTOP_DIR = Path(r"C:\Users\AITHA VENKATA SAI\OneDrive\Desktop")
DOCS_DIR = ROOT_DIR / "docs"
DOCS_DIR.mkdir(exist_ok=True)

EDGE_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if not os.path.exists(EDGE_PATH):
    EDGE_PATH = r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"

PDF_OUT_DESKTOP = DESKTOP_DIR / "ScamShield_Graph_Project_Expo_Documentation.pdf"
PDF_OUT_DOCS = DOCS_DIR / "ScamShield_Graph_Project_Expo_Documentation.pdf"
MD_OUT_DESKTOP = DESKTOP_DIR / "ScamShield_Project_Expo_Complete_Dossier.md"
MD_OUT_DOCS = DOCS_DIR / "PROJECT_EXPO_COMPREHENSIVE_DOCUMENTATION.md"

print(f"Target PDF: {PDF_OUT_DESKTOP}")
print(f"Target Markdown: {MD_OUT_DESKTOP}")
