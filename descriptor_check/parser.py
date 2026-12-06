"""Validate descriptor syntax and key encodings without deriving keys."""
from dataclasses import dataclass
import re
from .base58check import decode
from .checksum import CHECKSUM_CHARSET, descsum_create, descsum_expand

@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    check_id: str
    severity: str
    message: str

@dataclass
class CheckReport:
    files: int
    descriptors: int
    findings: list[Finding]

    @property
    def errors(self) -> int:
        return sum(f.severity == 'error' for f in self.findings)

    @property
    def warnings(self) -> int:
        return sum(f.severity == 'warning' for f in self.findings)

def matches(pattern: str, value: str) -> bool:
    return re.fullmatch(pattern, value, re.ASCII) is not None

def valid_step(step: str) -> bool:
    if not matches(r"[0-9]+[h']?", step):
        return False
    digits = step.rstrip("h'").lstrip('0') or '0'
    return len(digits) < 10 or (len(digits) == 10 and digits <= '2147483647')

def split_args(text: str) -> list[str] | None:
    stack = []
    result = []
    start = 0
    for i, c in enumerate(text):
        if c in '({':
            stack.append(c)
        elif c in ')}':
            if not stack or stack.pop() != ('(' if c == ')' else '{'):
                return None
        elif c == ',' and not stack:
            result.append(text[start:i])
            start = i + 1
    if stack:
        return None
    result.append(text[start:])
    return result

def parens_balanced(text: str) -> bool:
    """Return True when the parentheses alone in text are balanced."""
    depth = 0
    for c in text:
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            if depth < 0:
                return False
    return depth == 0

class Parser:
    def __init__(self, file: str, line: int):
        self.file, self.line = file, line
        self.findings: list[Finding] = []

    def add(self, check: str, message: str, severity: str = 'error') -> None:
        self.findings.append(Finding(self.file, self.line, check, severity, message))

    def key(self, expr: str, context: str, compressed: bool = False) -> str | None:
        def bad(message: str) -> None:
            self.add('key-expr', message)
        if not expr or expr != expr.strip():
            bad('Invalid key expression')
            return None
        if expr.startswith('['):
            if ']' not in expr:
                bad('Unclosed key origin')
                return None
            origin, expr = expr[1:].split(']', 1)
            parts = origin.split('/')
            if not matches(r'[0-9a-fA-F]{8}', parts[0]):
                bad(f"Invalid key origin fingerprint '{parts[0]}' (expected 8 hex characters)")
                return None
            if any(not valid_step(s) for s in parts[1:]):
                bad('Invalid key origin derivation step')
                return None
        if not expr or '[' in expr or ']' in expr:
            bad('Invalid key origin or missing key')
            return None
        parts = expr.split('/')
        token, steps = parts[0], parts[1:]
        extended = token.startswith(('xpub', 'xprv'))
        if steps and not extended:
            bad('Derivation requires an extended key')
            return None
        for i, step in enumerate(steps):
            if matches(r"\*[h']?", step):
                if i != len(steps)-1:
                    bad('Wildcard must be the final derivation step')
                    return None
            elif not valid_step(step):
                bad('Invalid derivation step')
                return None
        kind = None
        if extended:
            payload, error = decode(token)
            prefix = token[:4]
            if error:
                self.add('key-form', f'Invalid {prefix} base58check: {error}')
                return None
            version = bytes.fromhex('0488b21e' if prefix == 'xpub' else '0488ade4')
            if len(payload) != 78 or payload[:4] != version:
                self.add('key-form', f'Invalid {prefix} payload')
                return None
            # BIP32: payload[45] begins the 33-byte key data; public keys
            # start 0x02/0x03 and private keys are 0x00-prefixed.
            marker = payload[45]
            if (prefix == 'xpub' and marker not in (2, 3)) or (prefix == 'xprv' and marker != 0):
                self.add('key-form', f'Invalid {prefix} key data marker 0x{marker:02x}')
                return None
            kind = 'compressed'
        elif matches(r'[0-9a-fA-F]+', token):
            if len(token) == 64:
                kind = 'xonly'
            elif len(token) == 66 and token[:2] in ('02', '03'):
                kind = 'compressed'
            elif len(token) == 130 and token[:2] == '04':
                kind = 'uncompressed'
            else:
                self.add('key-form', 'Invalid public key hex')
                return None
        elif token.startswith(('5', 'K', 'L')):
            payload, error = decode(token)
            if error:
                self.add('key-form', f'Invalid WIF base58check: {error}')
                return None
            if len(payload) == 33 and payload[0] == 0x80 and token[0] == '5':
                kind = 'uncompressed-wif'
            elif len(payload) == 34 and payload[0] == 0x80 and payload[-1] == 1:
                kind = 'compressed'
            else:
                self.add('key-form', 'Invalid WIF payload')
                return None
        else:
            self.add('key-form', 'Invalid key form')
            return None
        if kind == 'xonly' and context != 'TR':
            self.add('tr-rules', 'X-only key is only valid under tr()')
        if kind.startswith('uncompressed') and context == 'TR':
            self.add('tr-rules', 'Uncompressed key is not allowed under tr()')
        elif kind.startswith('uncompressed') and compressed:
            label = 'WIF' if kind == 'uncompressed-wif' else 'public'
            self.add('script-expr', f'Uncompressed {label} key is not allowed in this SegWit descriptor')
        return kind

    def tree(self, text: str) -> None:
        if not text:
            self.add('tr-rules', 'Invalid Taproot tree')
        elif text.startswith('{'):
            if not text.endswith('}'):
                self.add('tr-rules', 'Invalid Taproot tree')
                return
            parts = split_args(text[1:-1])
            if parts is None or len(parts) != 2 or not all(parts):
                self.add('tr-rules', 'Invalid Taproot tree')
                return
            for part in parts:
                self.tree(part)
        else:
            self.script(text, 'TR')

    def script(self, text: str, context: str = 'TOP') -> None:
        match = re.match(r'([A-Za-z][A-Za-z0-9_]*)\(', text, re.ASCII)
        if not match or not text.endswith(')'):
            self.add('script-expr', 'Invalid script expression')
            return
        name = match.group(1)
        args = split_args(text[match.end():-1])
        if args is None:
            # Strict NAME(ARGS) framing failures (unmatched parentheses) are script-expr;
            # only brace-only imbalance in a Taproot tree position is a tr-rules error.
            if parens_balanced(text[match.end():-1]) and (name == 'tr' or context == 'TR'):
                self.add('tr-rules', 'Invalid Taproot tree')
            else:
                self.add('script-expr', 'Unbalanced script expression')
            return
        known = {'pk','pkh','sh','wpkh','wsh','multi','sortedmulti','combo','raw','addr','tr','multi_a','sortedmulti_a'}
        if name not in known:
            self.add('script-expr', 'unknown expression, not checked', 'warning')
            return
        if name == 'tr' and context != 'TOP':
            self.add('tr-rules', 'tr() is only valid as a top-level expression')
            return
        if context == 'TR' and name not in {'pk','pkh','multi_a','sortedmulti_a'}:
            self.add('tr-rules', 'Expression is not allowed under tr()')
            return
        if name == 'tr':
            if len(args) not in (1, 2) or not args[0]:
                self.add('tr-rules', 'tr() requires one or two arguments')
                return
            self.key(args[0], 'TR')
            if len(args) == 2:
                self.tree(args[1])
            return
        allowed = {'sh': ('TOP',), 'wsh': ('TOP','SH'), 'wpkh': ('TOP','SH'), 'combo': ('TOP',), 'raw': ('TOP',), 'addr': ('TOP',), 'multi_a': ('TR',), 'sortedmulti_a': ('TR',)}
        if name in allowed and context not in allowed[name]:
            self.add('script-expr', f'{name}() is not allowed in this context')
            return
        if name in ('multi','sortedmulti','multi_a','sortedmulti_a'):
            keys = args[1:]
            limit = 999 if name.endswith('_a') else {'TOP': 3, 'SH': 15, 'WSH': 20}[context]
            if not matches(r'[0-9]+', args[0]) or not keys or len(keys) > limit:
                self.add('script-expr', 'Invalid multisig threshold or key count')
                return
            threshold = args[0].lstrip('0') or '0'
            if len(threshold) > len(str(len(keys))) or int(threshold) < 1 or int(threshold) > len(keys):
                self.add('script-expr', 'Invalid multisig threshold or key count')
                return
            kinds = [self.key(key, context, context == 'WSH') for key in keys]
            if context == 'SH' and all(kinds) and 3 + sum(66 if k.startswith('uncompressed') else 34 for k in kinds) > 520:
                self.add('script-expr', 'Multisig script exceeds 520 bytes')
            return
        if len(args) != 1:
            self.add('script-expr', f'{name}() requires one argument')
            return
        if name in ('pk','pkh','wpkh','combo'):
            self.key(args[0], context, context == 'WSH' or name == 'wpkh')
        elif name in ('sh','wsh'):
            self.script(args[0], name.upper())
        elif name == 'raw':
            if not matches(r'[0-9a-fA-F]+', args[0]) or len(args[0]) % 2:
                self.add('script-expr', 'Invalid raw hex')
        elif name == 'addr' and not matches(r'[A-Za-z0-9]+', args[0]):
            self.add('script-expr', 'Invalid address token')

def check_descriptor(line: str, *, require_checksum: bool = False, file_name: str = '<input>', line_no: int = 1) -> list[Finding]:
    p = Parser(file_name, line_no)
    if line.count('#') > 1:
        p.add('checksum', "Multiple '#' symbols")
        return p.findings
    payload = line
    if '#' in line:
        payload, provided = line.split('#')
        if len(provided) != 8:
            p.add('checksum', f'Expected 8 character checksum, not {len(provided)} characters')
        else:
            invalid = next((c for c in provided if c not in CHECKSUM_CHARSET), None)
            if invalid is not None:
                p.add('checksum', f"Invalid checksum character '{invalid}'")
            elif descsum_expand(payload) is not None:
                computed = descsum_create(payload)[-8:]
                if provided != computed:
                    p.add('checksum', f"Provided checksum '{provided}' does not match computed checksum '{computed}'")
    if descsum_expand(payload) is None:
        p.add('checksum', 'Invalid characters in payload')
        return p.findings
    if '#' not in line and require_checksum:
        p.add('checksum', 'Missing checksum')
    try:
        p.script(payload)
    except RecursionError:
        p.add('script-expr', 'Descriptor nesting is too deep')
    return p.findings

def check_lines(file_name: str, text: str, *, require_checksum: bool = False) -> tuple[int, list[Finding]]:
    count = 0
    findings = []
    for number, line in enumerate(text.split('\n'), 1):
        if line.endswith('\r'):
            line = line[:-1]
        if not line.strip() or line.startswith('//'):
            continue
        count += 1
        findings.extend(check_descriptor(line, require_checksum=require_checksum, file_name=file_name, line_no=number))
    return count, findings
