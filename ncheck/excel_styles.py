"""Стили оформления Excel-отчётов.

Вынесены из ncheck.config, чтобы импорт настроек не тянул openpyxl.
"""

from openpyxl.styles import Alignment, Border, PatternFill, Side

FILL_FREE     = PatternFill("solid", fgColor="C6EFCE")
FILL_OCCUPIED = PatternFill("solid", fgColor="FFFFFF")
FILL_CONFLICT = PatternFill("solid", fgColor="FFC7CE")
FILL_OFFLINE  = PatternFill("solid", fgColor="FFE699")
FILL_HEADER   = PatternFill("solid", fgColor="D9E1F2")
FILL_CHANGE   = PatternFill("solid", fgColor="FFEB9C")

_THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=_THIN, right=_THIN, top=_THIN, bottom=_THIN)
CENTER = Alignment(horizontal="center", vertical="center")
LEFT   = Alignment(horizontal="left",   vertical="center")
