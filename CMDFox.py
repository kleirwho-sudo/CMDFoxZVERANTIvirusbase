# -*- coding: utf-8 -*-
"""CMDFox — точка входа"""
import os
import sys
import configparser
ROOT = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, "frozen", False):
    ROOT = os.path.dirname(sys.executable)

MODULES = (
    "fox_core.py",
    "fox_mod_store.py",
    "fox_mod_scan.py",
    "fox_mod_view.py",
    "fox_mod_shell.py",
)

def _exec_module(path: str, ns: dict) -> None:
    with open(path, encoding="utf-8") as fh:
        code = compile(fh.read(), path, "exec")
    exec(code, ns)


def run():
    ns = {"__name__": "__main__", "__file__": os.path.join(ROOT, "CMDFox.py")}
    for mod in MODULES:
        path = os.path.join(ROOT, mod)
        if not os.path.isfile(path):
            print(f"Отсутствует модуль: {path}")
            sys.exit(1)
        _exec_module(path, ns)
    ns.get("run_app", ns["main"])()


if __name__ == "__main__":
    run()

import os
import sys
import configparser
def ensure_directory(directory):
    if not os.path.exists(directory):
        os.makedirs(directory)

def save_file(file_content, file_name, directory):
    full_path = os.path.join(directory, file_name)
    with open(full_path, 'wb') as f:
        f.write(file_content)

def main():
    if len(sys.argv) < 3:
        print("Usage: python CMDFox.py <source_file> <destination_directory>")
        sys.exit(1)

    source_file = sys.argv[1]
    destination_dir = sys.argv[2]

    try:
        with open(source_file, 'rb') as f:
            file_content = f.read()
    except FileNotFoundError:
        print(f"File {source_file} not found.")
        sys.exit(1)

    ensure_directory(destination_dir)
    save_file(file_content, os.path.basename(source_file), destination_dir)

if __name__ == "__main__":
    main()

