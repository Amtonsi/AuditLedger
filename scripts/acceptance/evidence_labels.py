"""Names in aggregate reports, independent of the application and its dependencies."""

KINDS = frozenset(("registry", "file", "variable", "service", "textfilecontent54", "xmlfilecontent",
                   "environmentvariable58", "wmi57", "wmi", "cmdlet", "process58", "family", "system_info"))
REASONS = frozenset(("object_missing", "comparison", "collection", "test_missing", "state_missing",
                     "variable", "item_missing", "no_items", "state", "missing_item"))
FLAGS = frozenset(("complete", "incomplete", "does not exist", "error", "not collected", "not applicable"))
CLASSES = frozenset(("vulnerability", "inventory", "compliance", "patch", "miscellaneous"))
