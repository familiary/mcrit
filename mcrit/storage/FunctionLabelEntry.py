import datetime
import re
from typing import Any, Dict, List, Optional, Tuple

# what PUT /functions/{id} accepts as a name, and so as a label
_VALID_LABEL = re.compile(r"[ -~]{1,256}")
# names smda makes up for functions it has no symbol for
_GENERATED_NAME = re.compile(r"sub_[a-fA-F0-9]{1,16}")


class FunctionLabelEntry:
    # where a label came from, see normalizeSource
    SOURCE_MANUAL = "manual"
    SOURCE_MATCH = "match"

    # MCRIT specific
    function_id: Optional[int]
    function_label: str
    username: str
    timestamp: datetime.datetime
    # None for a label stored before sources were recorded, or one a report or an import brought
    source: Optional[Dict[str, Any]]

    def __init__(
        self,
        function_label: str,
        username: str,
        function_id: Optional[int] = None,
        timestamp: Optional[datetime.datetime] = None,
        source: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.function_label = function_label
        self.username = username
        self.function_id = function_id
        self.timestamp = timestamp if timestamp is not None else datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        self.source = source

    @classmethod
    def normalizeSource(cls, source) -> Dict[str, Any]:
        """Where a label came from, as it is stored; ValueError for anything else (#337).

        Either {"type": "manual"}, a name somebody typed, or {"type": "match", "function_id": ...,
        "score": ...} for a name taken over from a matched function: the id of that function and
        the score (0 to 100) it matched with, and optionally "is_pichash" for an exact match.
        """
        if not isinstance(source, dict) or not isinstance(source.get("type"), str):
            raise ValueError('a label source is {"type": "manual"} or {"type": "match", "function_id": ..., "score": ...}')
        if source["type"] == cls.SOURCE_MANUAL:
            if set(source) != {"type"}:
                raise ValueError("a manual label source takes no further fields")
            return {"type": cls.SOURCE_MANUAL}
        if source["type"] != cls.SOURCE_MATCH:
            raise ValueError('the type of a label source is "manual" or "match"')
        unknown = sorted(set(source) - {"type", "function_id", "score", "is_pichash"})
        if unknown:
            raise ValueError("unknown fields in the label source: %s" % ", ".join(key[:40] for key in unknown))
        function_id = source.get("function_id")
        # bool is an int to Python, and neither an id nor a score
        if isinstance(function_id, bool) or not isinstance(function_id, int) or not 0 <= function_id < 2**63:
            raise ValueError("the function_id of a label source is the id of the matched function")
        score = source.get("score")
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 100:
            raise ValueError("the score of a label source is a number from 0 to 100")
        normalized: Dict[str, Any] = {"type": cls.SOURCE_MATCH, "function_id": function_id, "score": float(score)}
        if "is_pichash" in source:
            if not isinstance(source["is_pichash"], bool):
                raise ValueError("is_pichash of a label source is true or false")
            normalized["is_pichash"] = source["is_pichash"]
        return normalized

    @classmethod
    def importedSource(cls, source) -> Optional[Dict[str, Any]]:
        """The source of a label that arrives with an import, None when it states none that can be kept.

        Function ids are given out anew by the instance that imports, so the id of the matched
        function means nothing here and is dropped: the label still says that it came from a match
        and with which score, not from which function.
        """
        if not isinstance(source, dict):
            return None
        try:
            # function_id 0 only passes the check, it is not kept
            normalized = cls.normalizeSource({**source, "function_id": 0} if source.get("type") == cls.SOURCE_MATCH else source)
        except (TypeError, ValueError):
            return None
        normalized.pop("function_id", None)
        return normalized

    @staticmethod
    def isGeneratedName(function_name) -> bool:
        """Whether the name is one made up for a function without a symbol (sub_401000), by the rule labelFromReport applies."""
        return isinstance(function_name, str) and _GENERATED_NAME.match(function_name.strip()) is not None

    @classmethod
    def isRealName(cls, function_name) -> bool:
        """Whether the name says something about the function: not empty, not blank and not generated."""
        return isinstance(function_name, str) and bool(function_name.strip()) and not cls.isGeneratedName(function_name)

    @staticmethod
    def asRenameName(function_name: str) -> Optional[str]:
        """The name as PUT /functions/{id} would take and store it, None for one it refuses.

        The first report of a sample keeps names of any length and alphabet (see labelFromReport),
        a rename takes 1 to 256 printable ASCII characters and strips them.
        """
        stripped = function_name.strip()
        return stripped if _VALID_LABEL.fullmatch(stripped) else None

    @classmethod
    def currentLabel(cls, function_name, function_labels: List["FunctionLabelEntry"]) -> Optional[Tuple[str, Optional["FunctionLabelEntry"]]]:
        """The one name a function goes by and the label entry that gave it, or None for an unnamed function (#337).

        A function has a name of its own and a history of labels, and the two can disagree: a
        rename sets both, a report submitted again for a sample that exists adds labels and leaves
        the name, an import can bring either without the other. The function's own name wins when
        it is a real one, together with the newest label that reads the same - or with None when no
        label does, so who set it and when is unknown. Otherwise the newest real label counts.
        Generated names (sub_401000), which an import also files as labels, never count.

        Timestamps are compared by the second, which is all a stored label keeps, and of two labels
        from the same second the one stored later is the newer: every storage answers the same.
        """
        newest_first = sorted((label for label in function_labels if cls.isRealName(label.function_label)), key=lambda label: label.timestamp.replace(microsecond=0))[::-1]
        if cls.isRealName(function_name):
            return function_name, next((label for label in newest_first if label.function_label == function_name), None)
        if not newest_first:
            return None
        return newest_first[0].function_label, newest_first[0]

    @staticmethod
    def labelFromReport(function_name, checked: bool = False) -> Optional[str]:
        """The label a submitted report's function name gives, or None for no label.

        A name smda generated says nothing and gives no label. With checked, the name is held to what
        PUT /functions/{id} accepts, 1 to 256 printable ASCII characters once stripped: a report for
        a sample that exists already labels functions that may well be someone else's. The first
        report of a sample keeps every name its disassembly found, long and non-ASCII ones included.
        """
        if not isinstance(function_name, str) or not function_name or _GENERATED_NAME.match(function_name):
            return None
        if not checked:
            return function_name
        label = function_name.strip()
        return label if _VALID_LABEL.fullmatch(label) else None

    def setFunctionId(self, function_id):
        self.function_id = function_id

    def toDict(self):
        function_entry = {
            "function_label": self.function_label,
            "username": self.username,
            "timestamp": self.timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        # left out when unknown, so a label from before sources were recorded is stored and exported as it was
        if self.source is not None:
            function_entry["source"] = dict(self.source)
        return function_entry

    @classmethod
    def fromDict(cls, entry_dict):
        function_label_entry = cls("", "")
        function_label_entry.function_label = entry_dict["function_label"]
        # function_entry.function_id = entry_dict["function_id"]
        function_label_entry.username = entry_dict["username"]
        function_label_entry.function_id = entry_dict["function_id"] if "function_id" in entry_dict else None
        function_label_entry.timestamp = datetime.datetime.strptime(entry_dict["timestamp"], "%Y-%m-%dT%H:%M:%S")
        # absent in labels stored or exported before #337; anything that is not a source reads as unknown
        source = entry_dict.get("source")
        function_label_entry.source = dict(source) if isinstance(source, dict) and isinstance(source.get("type"), str) else None
        return function_label_entry

    def __str__(self):
        return f"FunctionLabel: '{self.function_label}' -- by user: {self.username}"
