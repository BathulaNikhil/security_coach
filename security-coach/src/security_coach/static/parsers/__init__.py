"""Language parsers for static analysis."""

from .base import ParseResult, parse_file
from .javascript import parse_javascript
from .python_ast import parse_python

__all__ = ["ParseResult", "parse_file", "parse_javascript", "parse_python"]
