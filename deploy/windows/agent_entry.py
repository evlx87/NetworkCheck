#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Точка входа PyInstaller для автономного исполняемого файла ncheck-agent."""

import sys

from ncheck.agent.cli import main

if __name__ == "__main__":
    sys.exit(main())
