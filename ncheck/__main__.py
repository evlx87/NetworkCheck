#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Позволяет запускать пакет как `python -m ncheck`."""
import sys

from ncheck.cli import main

if __name__ == "__main__":
    sys.exit(main())
