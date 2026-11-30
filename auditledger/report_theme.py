"""Graphite and gold styling for printed reports."""

from reportlab.lib.colors import HexColor


INK = HexColor("#202124")
GRAPHITE = HexColor("#25272A")
GOLD = HexColor("#F4CB35")
WASH = HexColor("#FFF3C1")
STRIPE = HexColor("#F6F4EC")
MUTED = HexColor("#56534B")
LINK_HEX = "#685000"
LINK = HexColor(LINK_HEX)

TITLE_STYLE = {"textColor": INK, "backColor": WASH, "borderPadding": (3, 6, 3, 6)}
