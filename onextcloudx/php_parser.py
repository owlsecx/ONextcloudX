from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# SAFE PHP TOKENIZER / ARRAY-LITERAL PARSER (never executes)
# ═══════════════════════════════════════════════════════════════


# SAFE PHP ARRAY-LITERAL PARSER
#   Tokenises config.php and evaluates ONLY literals:
#   strings, numbers, true/false/null, array()/[] (assoc + list),
#   string concatenation and a small set of harmless constant
#   expressions (60*60*24). Anything else becomes a PhpExpr
#   placeholder or raises ParseError — code is never executed.
# ═══════════════════════════════════════════════════════════════

class ParseError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.msg = msg
        self.line = line

class PhpExpr:
    """Opaque placeholder for a non-literal PHP expression (getenv('X'), CONSTANT ...)."""

    def __init__(self, src: str, line: int = 0) -> None:
        self.src = src
        self.line = line

    def __str__(self) -> str:
        return "<php:" + self.src[:60] + ">"

class Tok:
    __slots__ = ("kind", "val", "line")

    def __init__(self, kind: str, val: Any, line: int) -> None:
        self.kind = kind   # STR NUM ID VAR OP OPEN CLOSE EOF
        self.val = val
        self.line = line

    def __repr__(self) -> str:
        return self.kind + ":" + repr(self.val) + "@" + str(self.line)

_PHP_DQ_ESC = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "e": "\x1b", "f": "\f",
               "\\": "\\", "$": "$", '"': '"', "0": "\0"}
_PHP_OPS = ("=>", "::", "**", "<<", ">>", "(", ")", "[", "]", ",", ";", "=", ".", "+", "-", "*", "/", "|",
            "&", "?", ":", "!", "%", "@", "~", "^", "<", ">", "{", "}")
_PHP_NUM_RE = re.compile(r"0[xX][0-9a-fA-F_]+|0[bB][01_]+|\d[\d_]*(\.\d+)?([eE][+-]?\d+)?|\.\d+")
_PHP_ID_RE = re.compile(r"[A-Za-z_\\\x80-\xff][A-Za-z0-9_\\\x80-\xff]*")
_PHP_VAR_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*")

def php_tokenize(text: str) -> List[Tok]:
    """Tokenise PHP source. Inline HTML outside <?php ... ?> is skipped."""
    toks: List[Tok] = []
    i, n, line = 0, len(text), 1
    in_php = False
    while i < n:
        if not in_php:
            j = text.find("<?php", i)
            k = text.find("<?=", i)
            if j < 0 and k < 0:
                break
            if j < 0 or (0 <= k < j):
                raise ParseError("short echo tag <?= is not a configuration literal", line + text.count("\n", i, k))
            line += text.count("\n", i, j)
            i = j + 5
            in_php = True
            continue
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r\f\v":
            i += 1
            continue
        if text.startswith("?>", i):
            in_php = False
            i += 2
            continue
        if c == "#" or text.startswith("//", i):
            j = i
            while j < n and text[j] != "\n" and not text.startswith("?>", j):
                j += 1
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ParseError("unterminated block comment", line)
            line += text.count("\n", i, j)
            i = j + 2
            continue
        if c == "'":
            j = i + 1
            buf: List[str] = []
            while j < n and text[j] != "'":
                if text[j] == "\\" and j + 1 < n and text[j + 1] in "'\\":
                    buf.append(text[j + 1])
                    j += 2
                    continue
                if text[j] == "\n":
                    line += 1
                buf.append(text[j])
                j += 1
            if j >= n:
                raise ParseError("unterminated single-quoted string", line)
            toks.append(Tok("STR", "".join(buf), line))
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            start_line = line
            buf2: List[str] = []
            interp = False
            while j < n and text[j] != '"':
                ch = text[j]
                if ch == "\\" and j + 1 < n:
                    nx = text[j + 1]
                    if nx in _PHP_DQ_ESC:
                        buf2.append(_PHP_DQ_ESC[nx])
                        j += 2
                        continue
                    buf2.append(ch)
                    j += 1
                    continue
                if ch == "$" and j + 1 < n and (text[j + 1].isalpha() or text[j + 1] in "_{"):
                    interp = True
                if ch == "\n":
                    line += 1
                buf2.append(ch)
                j += 1
            if j >= n:
                raise ParseError("unterminated double-quoted string", start_line)
            s = "".join(buf2)
            toks.append(Tok("STR", PhpExpr('"' + s + '"', start_line) if interp else s, start_line))
            i = j + 1
            continue
        if text.startswith("<<<", i):
            raise ParseError("heredoc / nowdoc is not used by generated configs", line)
        m2 = _PHP_VAR_RE.match(text, i)
        if m2:
            toks.append(Tok("VAR", m2.group(0), line))
            i = m2.end()
            continue
        if c.isdigit() or (c == "." and i + 1 < n and text[i + 1].isdigit()):
            m3 = _PHP_NUM_RE.match(text, i)
            if m3:
                raw = m3.group(0).replace("_", "")
                try:
                    if raw.lower().startswith("0x"):
                        val: Any = int(raw, 16)
                    elif raw.lower().startswith("0b"):
                        val = int(raw, 2)
                    elif re.fullmatch(r"0[0-7]+", raw):
                        val = int(raw, 8)
                    elif any(ch in raw for ch in ".eE"):
                        val = float(raw)
                    else:
                        val = int(raw)
                except ValueError:
                    raise ParseError("bad number " + raw, line)
                toks.append(Tok("NUM", val, line))
                i = m3.end()
                continue
        m4 = _PHP_ID_RE.match(text, i)
        if m4:
            toks.append(Tok("ID", m4.group(0), line))
            i = m4.end()
            continue
        for op in _PHP_OPS:
            if text.startswith(op, i):
                toks.append(Tok("OP", op, line))
                i += len(op)
                break
        else:
            raise ParseError("unexpected character " + repr(c), line)
    toks.append(Tok("EOF", None, line))
    return toks

_SAFE_FUNCS: Set[str] = {"getenv", "env", "sys_get_temp_dir", "dirname", "realpath", "__dir__", "constant"}
_DANGEROUS_IDS: Set[str] = {"eval", "system", "exec", "shell_exec", "passthru", "popen", "proc_open", "assert",
                            "include", "include_once", "require", "require_once", "file_get_contents",
                            "file_put_contents", "base64_decode", "gzinflate", "str_rot13", "create_function",
                            "call_user_func", "preg_replace", "unserialize", "curl_exec", "fopen", "echo", "print"}

class PhpConfigParser:
    """Recursive-descent evaluator for the literal subset used by Nextcloud's config.php."""

    def __init__(self, toks: List[Tok]) -> None:
        self.t = toks
        self.i = 0
        self.data: Dict[str, Any] = {}
        self.lines: Dict[str, int] = {}
        self.dynamic: List[Tuple[str, str, int]] = []
        self.suspicious: List[Tuple[str, int]] = []

    def peek(self, k: int = 0) -> Tok:
        return self.t[min(self.i + k, len(self.t) - 1)]

    def next(self) -> Tok:
        tok = self.t[self.i]
        self.i = min(self.i + 1, len(self.t) - 1)
        return tok

    def accept(self, kind: str, val: Any = None) -> Optional[Tok]:
        tok = self.peek()
        if tok.kind == kind and (val is None or tok.val == val):
            return self.next()
        return None

    def expect(self, kind: str, val: Any = None) -> Tok:
        tok = self.accept(kind, val)
        if tok is None:
            got = self.peek()
            raise ParseError("expected " + (str(val) if val else kind) + " but found " + repr(got.val), got.line)
        return tok

    # statements ------------------------------------------------
    def parse(self) -> None:
        while self.peek().kind != "EOF":
            tok = self.peek()
            if tok.kind == "VAR" and tok.val == "$CONFIG":
                self.next()
                if self.accept("OP", "="):
                    v = self.value(top=True)
                    if not isinstance(v, dict):
                        raise ParseError("$CONFIG must be an array", tok.line)
                    self.data.update(v)
                elif self.accept("OP", "["):
                    k = self.value()
                    self.expect("OP", "]")
                    self.expect("OP", "=")
                    line = self.peek().line
                    v = self.value()
                    ks = str(k)
                    self.data[ks] = v
                    self.lines[ks] = line
                    self._note_dynamic(ks, v, line)
                else:
                    raise ParseError("unsupported $CONFIG statement", tok.line)
                self.expect("OP", ";")
                continue
            if tok.kind == "ID" and tok.val.lower() in ("declare", "namespace", "use"):
                # declare(strict_types=1); — skip to ';'
                while self.peek().kind != "EOF" and not (self.peek().kind == "OP" and self.peek().val == ";"):
                    self.next()
                self.accept("OP", ";")
                continue
            if tok.kind == "OP" and tok.val == ";":
                self.next()
                continue
            if tok.kind == "ID" and tok.val.lower() in _DANGEROUS_IDS:
                self.suspicious.append((tok.val, tok.line))
            raise ParseError("statement other than $CONFIG assignment: " + repr(tok.val), tok.line)

    def _note_dynamic(self, key: str, v: Any, line: int) -> None:
        if isinstance(v, PhpExpr):
            self.dynamic.append((key, v.src, line))
        elif isinstance(v, dict):
            for k2, v2 in v.items():
                self._note_dynamic(key + "." + str(k2), v2, line)
        elif isinstance(v, list):
            for v2 in v:
                self._note_dynamic(key, v2, line)

    # expressions -----------------------------------------------
    def value(self, top: bool = False) -> Any:
        left = self.term(top)
        while True:
            tok = self.peek()
            if tok.kind == "OP" and tok.val in (".", "+", "-", "*", "/", "|", "%", "**"):
                self.next()
                right = self.term(False)
                left = self._binop(tok.val, left, right, tok.line)
                continue
            return left

    def _binop(self, op: str, a: Any, b: Any, line: int) -> Any:
        if isinstance(a, PhpExpr) or isinstance(b, PhpExpr):
            return PhpExpr(str(a) + " " + op + " " + str(b), line)
        try:
            if op == ".":
                return _php_str(a) + _php_str(b)
            if isinstance(a, bool) or isinstance(b, bool) or not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
                return PhpExpr(repr(a) + op + repr(b), line)
            if op == "+":
                return a + b
            if op == "-":
                return a - b
            if op == "*":
                return a * b
            if op == "**":
                return a ** b if abs(b) < 64 else PhpExpr("pow", line)
            if op == "/":
                return a / b if b else PhpExpr("div0", line)
            if op == "%":
                return a % b if b else PhpExpr("mod0", line)
            if op == "|":
                return int(a) | int(b)
        except (TypeError, ValueError, OverflowError):
            pass
        return PhpExpr(repr(a) + op + repr(b), line)

    def term(self, top: bool = False) -> Any:
        tok = self.next()
        if tok.kind == "STR":
            return tok.val
        if tok.kind == "NUM":
            return tok.val
        if tok.kind == "OP" and tok.val == "-":
            v = self.term()
            return -v if isinstance(v, (int, float)) and not isinstance(v, bool) else PhpExpr("-" + str(v), tok.line)
        if tok.kind == "OP" and tok.val == "+":
            return self.term()
        if tok.kind == "OP" and tok.val == "(":
            v = self.value()
            self.expect("OP", ")")
            return v
        if tok.kind == "OP" and tok.val == "[":
            return self.array_body("]", top)
        if tok.kind == "OP" and tok.val == "@":
            return self.term()
        if tok.kind == "VAR":
            return PhpExpr(tok.val, tok.line)
        if tok.kind == "ID":
            low = tok.val.lower().lstrip("\\")
            if low == "true":
                return True
            if low == "false":
                return False
            if low == "null":
                return None
            if low == "array" and self.accept("OP", "("):
                return self.array_body(")", top)
            if low in _DANGEROUS_IDS:
                self.suspicious.append((tok.val, tok.line))
                raise ParseError("executable construct '" + tok.val + "' inside config", tok.line)
            # class constant  \OC\Memcache\APCu::class  /  PDO::MYSQL_ATTR_SSL_CA
            if self.accept("OP", "::"):
                nm = self.next()
                return PhpExpr(tok.val + "::" + str(nm.val), tok.line)
            if self.peek().kind == "OP" and self.peek().val == "(":
                self.next()
                args: List[Any] = []
                while not self.accept("OP", ")"):
                    args.append(self.value())
                    if not self.accept("OP", ","):
                        self.expect("OP", ")")
                        break
                if low not in _SAFE_FUNCS:
                    self.suspicious.append((tok.val, tok.line))
                return PhpExpr(tok.val + "(" + ", ".join(_php_str(a) if not isinstance(a, PhpExpr) else str(a)
                                                         for a in args) + ")", tok.line)
            return PhpExpr(tok.val, tok.line)   # bare constant (PHP_INT_MAX, __DIR__ ...)
        raise ParseError("unexpected token " + repr(tok.val), tok.line)

    def array_body(self, close: str, top: bool) -> Any:
        assoc: Dict[str, Any] = {}
        items: List[Any] = []
        is_assoc = False
        auto = 0
        while True:
            if self.accept("OP", close):
                break
            line = self.peek().line
            v = self.value()
            if self.accept("OP", "=>"):
                key = v
                line = self.peek().line if top is False else line
                val = self.value()
                ks = _php_key(key)
                is_assoc = True
                assoc[ks] = val
                if top:
                    self.lines[ks] = line
                    self._note_dynamic(ks, val, line)
            else:
                assoc[str(auto)] = v
                items.append(v)
                auto += 1
            if not self.accept("OP", ","):
                self.expect("OP", close)
                break
        if is_assoc or top:
            return assoc
        return items

def _php_str(v: Any) -> str:
    if v is True:
        return "1"
    if v is False or v is None:
        return ""
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)

def _php_key(k: Any) -> str:
    if isinstance(k, bool):
        return "1" if k else "0"
    if isinstance(k, float):
        return str(int(k))
    return str(k)
