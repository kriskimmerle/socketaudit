#!/usr/bin/env python3
"""
socketaudit - WebSocket Endpoint Security Linter

Zero-dependency static analysis for Python WebSocket endpoints.
Supports FastAPI, Flask-SocketIO, Django Channels, and raw websockets.

Usage:
    socketaudit [OPTIONS] [PATH]
    socketaudit app.py
    socketaudit --check --min-score 80 .

Author: Molty (github.com/kriskimmerle)
License: MIT
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


__version__ = "0.1.0"


class Severity(Enum):
    """Finding severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def score_penalty(self) -> int:
        """Return score penalty for this severity."""
        return {
            Severity.CRITICAL: 20,
            Severity.HIGH: 10,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }[self]


class FrameworkType(Enum):
    """Supported WebSocket frameworks."""
    FASTAPI = "fastapi"
    FLASK_SOCKETIO = "flask-socketio"
    DJANGO_CHANNELS = "django-channels"
    WEBSOCKETS = "websockets"
    UNKNOWN = "unknown"


@dataclass
class Finding:
    """A security finding in WebSocket code."""
    rule_id: str
    severity: Severity
    message: str
    file: str
    line: int | None = None
    context: str | None = None
    suggestion: str | None = None


@dataclass
class ScanResult:
    """Result of scanning a file."""
    file: str
    framework: FrameworkType
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
    grade: str = "A+"
    has_websocket: bool = False

    def add_finding(self, finding: Finding) -> None:
        """Add a finding and update score."""
        self.findings.append(finding)
        self.score = max(0, self.score - finding.severity.score_penalty())
        self._update_grade()

    def _update_grade(self) -> None:
        """Update grade based on score."""
        if self.score >= 100:
            self.grade = "A+"
        elif self.score >= 90:
            self.grade = "A"
        elif self.score >= 80:
            self.grade = "B"
        elif self.score >= 70:
            self.grade = "C"
        elif self.score >= 60:
            self.grade = "D"
        else:
            self.grade = "F"


# =============================================================================
# Framework Detection
# =============================================================================

def detect_framework(content: str) -> FrameworkType:
    """Detect which WebSocket framework is being used."""
    # FastAPI WebSockets
    if 'from fastapi import' in content and 'WebSocket' in content:
        return FrameworkType.FASTAPI
    if '@app.websocket' in content or '@router.websocket' in content:
        return FrameworkType.FASTAPI
    
    # Flask-SocketIO
    if 'from flask_socketio import' in content or 'flask_socketio' in content:
        return FrameworkType.FLASK_SOCKETIO
    if 'SocketIO(' in content or '@socketio.' in content:
        return FrameworkType.FLASK_SOCKETIO
    
    # Django Channels
    if 'from channels.' in content or 'channels.generic.websocket' in content:
        return FrameworkType.DJANGO_CHANNELS
    if 'WebsocketConsumer' in content or 'AsyncWebsocketConsumer' in content:
        return FrameworkType.DJANGO_CHANNELS
    
    # Raw websockets library
    if 'import websockets' in content or 'from websockets' in content:
        return FrameworkType.WEBSOCKETS
    if 'websockets.serve' in content or 'websockets.connect' in content:
        return FrameworkType.WEBSOCKETS
    
    return FrameworkType.UNKNOWN


def has_websocket_code(content: str) -> bool:
    """Check if file contains WebSocket-related code."""
    patterns = [
        r'WebSocket',
        r'websocket',
        r'@\w+\.websocket',
        r'SocketIO',
        r'socketio',
        r'@socketio\.',
        r'WebsocketConsumer',
        r'AsyncWebsocketConsumer',
        r'channels\.generic\.websocket',
        r'websockets\.serve',
        r'websockets\.connect',
    ]
    return any(re.search(p, content, re.IGNORECASE) for p in patterns)


# =============================================================================
# Security Rules
# =============================================================================

# WS01: Missing Authentication
AUTH_PATTERNS = [
    r'authenticate',
    r'authorization',
    r'auth_token',
    r'jwt',
    r'bearer',
    r'api_key',
    r'session',
    r'current_user',
    r'get_user',
    r'verify_token',
    r'HTTPBearer',
    r'OAuth',
    r'login_required',
    r'authenticated',
]

# WS02: Missing Message Validation
VALIDATION_PATTERNS = [
    r'validate',
    r'pydantic',
    r'schema',
    r'jsonschema',
    r'marshmallow',
    r'isinstance\s*\(',
    r'type\s*\(',
    r'\.get\s*\(',  # Safe dict access
]

# WS03: Dangerous Operations
DANGEROUS_PATTERNS = [
    (r'\beval\s*\(', 'eval() on message data'),
    (r'\bexec\s*\(', 'exec() on message data'),
    (r'json\.loads\s*\([^)]*\)\s*\[', 'unvalidated JSON field access'),
    (r'pickle\.loads', 'pickle deserialization'),
    (r'yaml\.load\s*\([^)]*\)', 'unsafe yaml.load'),
    (r'marshal\.loads', 'marshal deserialization'),
    (r'subprocess\.', 'subprocess call'),
    (r'os\.system\s*\(', 'os.system call'),
    (r'os\.popen\s*\(', 'os.popen call'),
    (r'__import__\s*\(', 'dynamic import'),
]

# WS04: SQL Injection
SQL_PATTERNS = [
    (r'execute\s*\(\s*f["\']', 'f-string SQL in execute()'),
    (r'execute\s*\([^)]*\.format\s*\(', '.format() SQL in execute()'),
    (r'execute\s*\([^)]*%\s*\(', '% formatting SQL in execute()'),
    (r'raw\s*\(\s*f["\']', 'f-string in raw SQL'),
    (r'cursor\.[^)]*\+\s*["\']', 'string concat in cursor'),
]

# WS05: File Operations
FILE_PATTERNS = [
    (r'open\s*\([^)]*message', 'file open with message data'),
    (r'open\s*\([^)]*data', 'file open with user data'),
    (r'pathlib\.Path\s*\([^)]*message', 'Path with message data'),
    (r'os\.path\.join\s*\([^)]*message', 'path join with message data'),
    (r'shutil\.', 'shutil file operation'),
    (r'\.write\s*\([^)]*message', 'write message to file'),
]

# WS06: Sensitive Data in Broadcast
SENSITIVE_BROADCAST = [
    (r'broadcast.*password', 'password in broadcast'),
    (r'broadcast.*token', 'token in broadcast'),
    (r'broadcast.*secret', 'secret in broadcast'),
    (r'broadcast.*api_key', 'API key in broadcast'),
    (r'emit.*password', 'password in emit'),
    (r'send.*password', 'password in send'),
    (r'send_json.*password', 'password in send_json'),
]

# WS07: Hardcoded Credentials
CREDENTIAL_PATTERNS = [
    (r'password\s*[=:]\s*["\'][^"\']{4,}["\']', 'hardcoded password'),
    (r'secret\s*[=:]\s*["\'][^"\']{4,}["\']', 'hardcoded secret'),
    (r'api_key\s*[=:]\s*["\'][a-zA-Z0-9]{16,}["\']', 'hardcoded API key'),
    (r'token\s*[=:]\s*["\'][a-zA-Z0-9_-]{20,}["\']', 'hardcoded token'),
    (r'ghp_[a-zA-Z0-9]{36}', 'GitHub PAT'),
    (r'sk-[a-zA-Z0-9]{32,}', 'OpenAI API key'),
]


def scan_for_patterns(
    content: str,
    patterns: list[tuple[str, str]],
    rule_id: str,
    severity: Severity,
    message_template: str,
    filepath: str
) -> list[Finding]:
    """Scan content for regex patterns and return findings."""
    findings = []
    lines = content.split('\n')
    
    for i, line in enumerate(lines, 1):
        stripped = line.lstrip()
        if stripped.startswith('#'):
            continue
        
        for pattern, desc in patterns:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    rule_id=rule_id,
                    severity=severity,
                    message=message_template.format(desc=desc),
                    file=filepath,
                    line=i,
                    context=line.strip()[:100]
                ))
                break
    
    return findings


# =============================================================================
# AST-Based Analysis
# =============================================================================

class WebSocketVisitor(ast.NodeVisitor):
    """AST visitor for WebSocket security analysis."""
    
    def __init__(self, filepath: str, framework: FrameworkType):
        self.filepath = filepath
        self.framework = framework
        self.findings: list[Finding] = []
        self.websocket_handlers: list[tuple[str, int]] = []
        self.has_auth_check = False
        self.has_validation = False
        self.has_rate_limit = False
        self.has_size_limit = False
        self.current_handler: str | None = None
        self.handler_has_auth = False
        self.handler_has_validation = False
        
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Check function definitions for WebSocket handlers."""
        self._check_function(node)
        self.generic_visit(node)
    
    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Check async function definitions for WebSocket handlers."""
        self._check_function(node)
        self.generic_visit(node)
    
    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Analyze a function for WebSocket patterns."""
        func_name = node.name.lower()
        
        # Detect WebSocket handlers
        is_handler = False
        
        # Check decorators
        for decorator in node.decorator_list:
            dec_str = ast.unparse(decorator) if hasattr(ast, 'unparse') else str(decorator)
            if 'websocket' in dec_str.lower() or 'socketio' in dec_str.lower():
                is_handler = True
                break
        
        # Check function name patterns
        ws_names = ['websocket', 'ws_', 'on_connect', 'on_message', 'on_disconnect',
                   'connect', 'disconnect', 'receive', 'on_event', 'handle_']
        if any(n in func_name for n in ws_names):
            is_handler = True
        
        # Check parameters
        for arg in node.args.args:
            if arg.arg.lower() in ('websocket', 'ws', 'socket', 'sid'):
                is_handler = True
                break
        
        if is_handler:
            self.websocket_handlers.append((node.name, node.lineno))
            self.current_handler = node.name
            self.handler_has_auth = False
            self.handler_has_validation = False
            
            # Analyze handler body
            self._analyze_handler_body(node)
            
            # Check for missing auth in connect handlers
            if 'connect' in func_name or func_name.startswith('on_connect'):
                if not self.handler_has_auth:
                    self.findings.append(Finding(
                        rule_id="WS01",
                        severity=Severity.HIGH,
                        message=f"WebSocket connect handler '{node.name}' has no authentication check",
                        file=self.filepath,
                        line=node.lineno,
                        suggestion="Add authentication before accepting WebSocket connection"
                    ))
            
            self.current_handler = None
    
    def _analyze_handler_body(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Analyze the body of a WebSocket handler."""
        for child in ast.walk(node):
            # Check for auth patterns
            if isinstance(child, ast.Name):
                if any(p in child.id.lower() for p in AUTH_PATTERNS):
                    self.handler_has_auth = True
                    self.has_auth_check = True
            
            # Check for validation patterns
            if isinstance(child, ast.Call):
                call_str = ""
                if isinstance(child.func, ast.Name):
                    call_str = child.func.id.lower()
                elif isinstance(child.func, ast.Attribute):
                    call_str = child.func.attr.lower()
                
                if any(v in call_str for v in ['validate', 'parse', 'schema']):
                    self.handler_has_validation = True
                    self.has_validation = True
                
                # Check for rate limiting
                if any(r in call_str for r in ['rate_limit', 'throttle', 'limit']):
                    self.has_rate_limit = True
                
                # Check for size limits
                if any(s in call_str for s in ['max_size', 'max_length', 'limit']):
                    self.has_size_limit = True
    
    def visit_Call(self, node: ast.Call) -> None:
        """Check function calls for security issues."""
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        
        # WS08: Check for websocket.accept() without prior auth
        if func_name == 'accept' and self.current_handler:
            if 'connect' in self.current_handler.lower():
                # In FastAPI, accept() should be after auth check
                pass  # Already handled in _check_function
        
        # WS09: Check for broadcast/emit without room/target filtering
        if func_name in ('broadcast', 'emit', 'send'):
            # Check if it's a mass broadcast
            has_room = False
            has_to = False
            for keyword in node.keywords:
                if keyword.arg in ('room', 'to', 'target', 'namespace'):
                    has_room = True
                    break
            
            if not has_room and len(node.args) <= 2:
                # Might be unfiltered broadcast
                self.findings.append(Finding(
                    rule_id="WS09",
                    severity=Severity.LOW,
                    message=f"Broadcast/emit without explicit room or target",
                    file=self.filepath,
                    line=node.lineno,
                    suggestion="Consider using rooms/namespaces to limit broadcast scope"
                ))
        
        self.generic_visit(node)


def analyze_ast(content: str, filepath: str, framework: FrameworkType) -> tuple[list[Finding], bool]:
    """Perform AST-based analysis."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return [], False
    
    visitor = WebSocketVisitor(filepath, framework)
    visitor.visit(tree)
    
    has_handlers = len(visitor.websocket_handlers) > 0
    
    # Add findings for missing security patterns (only if handlers found)
    if has_handlers:
        if not visitor.has_auth_check:
            visitor.findings.append(Finding(
                rule_id="WS01",
                severity=Severity.HIGH,
                message="No authentication checks found in WebSocket handlers",
                file=filepath,
                suggestion="Add authentication verification before processing WebSocket messages"
            ))
        
        if not visitor.has_rate_limit:
            visitor.findings.append(Finding(
                rule_id="WS10",
                severity=Severity.MEDIUM,
                message="No rate limiting found for WebSocket connections",
                file=filepath,
                suggestion="Implement rate limiting to prevent DoS attacks"
            ))
    
    return visitor.findings, has_handlers


# =============================================================================
# Framework-Specific Checks
# =============================================================================

def check_fastapi_patterns(content: str, filepath: str) -> list[Finding]:
    """Check FastAPI-specific WebSocket patterns."""
    findings = []
    lines = content.split('\n')
    
    for i, line in enumerate(lines, 1):
        # Check for accept without try/except
        if 'await websocket.accept()' in line:
            # Check surrounding context for error handling
            context_start = max(0, i - 5)
            context_end = min(len(lines), i + 5)
            context = '\n'.join(lines[context_start:context_end])
            
            if 'try:' not in context and 'except' not in context:
                findings.append(Finding(
                    rule_id="WS11",
                    severity=Severity.LOW,
                    message="WebSocket accept without error handling",
                    file=filepath,
                    line=i,
                    suggestion="Wrap WebSocket handling in try/except for clean disconnection"
                ))
        
        # Check for missing close handling
        if '@app.websocket' in line or '@router.websocket' in line:
            # Find the function body
            func_start = i
            func_end = min(len(lines), i + 50)
            func_body = '\n'.join(lines[func_start:func_end])
            
            if 'WebSocketDisconnect' not in func_body and 'except' not in func_body:
                findings.append(Finding(
                    rule_id="WS12",
                    severity=Severity.LOW,
                    message="WebSocket handler may not handle disconnection properly",
                    file=filepath,
                    line=i,
                    suggestion="Handle WebSocketDisconnect exception for clean cleanup"
                ))
    
    return findings


def check_flask_socketio_patterns(content: str, filepath: str) -> list[Finding]:
    """Check Flask-SocketIO-specific patterns."""
    findings = []
    lines = content.split('\n')
    
    for i, line in enumerate(lines, 1):
        # Check for emit without room
        if 'emit(' in line and 'broadcast=True' in line:
            if 'room=' not in line:
                findings.append(Finding(
                    rule_id="WS09",
                    severity=Severity.MEDIUM,
                    message="Broadcast emit without room restriction",
                    file=filepath,
                    line=i,
                    suggestion="Consider using rooms to limit broadcast scope"
                ))
        
        # Check for missing namespace
        if '@socketio.on(' in line:
            if 'namespace=' not in line:
                findings.append(Finding(
                    rule_id="WS13",
                    severity=Severity.INFO,
                    message="SocketIO event handler without explicit namespace",
                    file=filepath,
                    line=i,
                    suggestion="Consider using namespaces to organize events"
                ))
    
    return findings


def check_django_channels_patterns(content: str, filepath: str) -> list[Finding]:
    """Check Django Channels-specific patterns."""
    findings = []
    lines = content.split('\n')
    
    in_consumer = False
    has_scope_check = False
    
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        
        # Track consumer class
        if 'class' in line and ('WebsocketConsumer' in line or 'AsyncWebsocketConsumer' in line):
            in_consumer = True
            has_scope_check = False
        
        if in_consumer:
            # Check for scope/user access (auth)
            if 'self.scope' in line and ('user' in line or 'session' in line):
                has_scope_check = True
            
            # Check for connect without auth
            if 'def connect(' in line or 'async def connect(' in line:
                # Look ahead for scope check
                lookahead = '\n'.join(lines[i:min(len(lines), i + 15)])
                if 'self.scope' not in lookahead or 'user' not in lookahead:
                    findings.append(Finding(
                        rule_id="WS01",
                        severity=Severity.HIGH,
                        message="Channels consumer connect() without user/session check",
                        file=filepath,
                        line=i,
                        suggestion="Check self.scope['user'] or session before accepting"
                    ))
            
            # Check for group_send without filtering
            if 'group_send' in line:
                findings.append(Finding(
                    rule_id="WS09",
                    severity=Severity.INFO,
                    message="group_send usage - ensure group membership is properly controlled",
                    file=filepath,
                    line=i
                ))
    
    return findings


# =============================================================================
# Main Scanner
# =============================================================================

def scan_file(filepath: Path, ignore_rules: set[str] | None = None) -> ScanResult | None:
    """Scan a Python file for WebSocket security issues."""
    ignore_rules = ignore_rules or set()
    
    try:
        content = filepath.read_text(encoding='utf-8')
    except Exception as e:
        result = ScanResult(file=str(filepath), framework=FrameworkType.UNKNOWN)
        result.add_finding(Finding(
            rule_id="WS00",
            severity=Severity.HIGH,
            message=f"Could not read file: {e}",
            file=str(filepath)
        ))
        return result
    
    # Check if file has WebSocket code
    if not has_websocket_code(content):
        return None
    
    framework = detect_framework(content)
    result = ScanResult(file=str(filepath), framework=framework, has_websocket=True)
    
    # Pattern-based checks
    checks = [
        ("WS03", Severity.CRITICAL, DANGEROUS_PATTERNS, "Dangerous operation: {desc}"),
        ("WS04", Severity.CRITICAL, SQL_PATTERNS, "SQL injection risk: {desc}"),
        ("WS05", Severity.HIGH, FILE_PATTERNS, "Unsafe file operation: {desc}"),
        ("WS06", Severity.HIGH, SENSITIVE_BROADCAST, "Sensitive data exposure: {desc}"),
        ("WS07", Severity.CRITICAL, CREDENTIAL_PATTERNS, "Hardcoded credential: {desc}"),
    ]
    
    for rule_id, severity, patterns, msg_template in checks:
        if rule_id not in ignore_rules:
            findings = scan_for_patterns(content, patterns, rule_id, severity, msg_template, str(filepath))
            for f in findings:
                result.add_finding(f)
    
    # AST-based checks
    ast_findings, has_handlers = analyze_ast(content, str(filepath), framework)
    for f in ast_findings:
        if f.rule_id not in ignore_rules:
            result.add_finding(f)
    
    # Framework-specific checks
    if framework == FrameworkType.FASTAPI:
        for f in check_fastapi_patterns(content, str(filepath)):
            if f.rule_id not in ignore_rules:
                result.add_finding(f)
    
    elif framework == FrameworkType.FLASK_SOCKETIO:
        for f in check_flask_socketio_patterns(content, str(filepath)):
            if f.rule_id not in ignore_rules:
                result.add_finding(f)
    
    elif framework == FrameworkType.DJANGO_CHANNELS:
        for f in check_django_channels_patterns(content, str(filepath)):
            if f.rule_id not in ignore_rules:
                result.add_finding(f)
    
    return result


def find_python_files(path: Path) -> list[Path]:
    """Find all Python files in a directory."""
    if path.is_file():
        if path.suffix == '.py':
            return [path]
        return []
    
    files = []
    for f in path.rglob('*.py'):
        # Skip common non-source directories
        parts = f.parts
        skip_dirs = {'__pycache__', '.venv', 'venv', '.git', 'node_modules', '.tox', 'build', 'dist'}
        if not any(d in parts for d in skip_dirs):
            files.append(f)
    
    return sorted(files)


def format_findings_text(results: list[ScanResult], verbose: bool = False) -> str:
    """Format scan results as human-readable text."""
    output = []
    
    total_findings = sum(len(r.findings) for r in results)
    
    for result in results:
        output.append(f"\n{'='*60}")
        output.append(f"File: {result.file}")
        output.append(f"Framework: {result.framework.value}")
        output.append(f"Score: {result.score}/100 ({result.grade})")
        output.append(f"Findings: {len(result.findings)}")
        output.append('='*60)
        
        if not result.findings:
            output.append("✅ No security issues found!")
            continue
        
        by_severity: dict[Severity, list[Finding]] = {}
        for f in result.findings:
            by_severity.setdefault(f.severity, []).append(f)
        
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            findings = by_severity.get(sev, [])
            if not findings:
                continue
            
            icon = {
                Severity.CRITICAL: "🔴",
                Severity.HIGH: "🟠",
                Severity.MEDIUM: "🟡",
                Severity.LOW: "🔵",
                Severity.INFO: "⚪",
            }[sev]
            
            output.append(f"\n{icon} {sev.value.upper()} ({len(findings)})")
            
            for f in findings:
                output.append(f"  [{f.rule_id}] {f.message}")
                if f.line:
                    output.append(f"         at line {f.line}")
                if f.context and verbose:
                    output.append(f"         > {f.context}")
                if f.suggestion and verbose:
                    output.append(f"         💡 {f.suggestion}")
    
    output.append(f"\n{'='*60}")
    output.append(f"Total: {len(results)} files, {total_findings} findings")
    
    return '\n'.join(output)


def format_findings_json(results: list[ScanResult]) -> str:
    """Format scan results as JSON."""
    data = {
        "files": [
            {
                "file": r.file,
                "framework": r.framework.value,
                "score": r.score,
                "grade": r.grade,
                "findings": [
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "message": f.message,
                        "line": f.line,
                        "context": f.context,
                        "suggestion": f.suggestion,
                    }
                    for f in r.findings
                ]
            }
            for r in results
        ],
        "summary": {
            "total_files": len(results),
            "total_findings": sum(len(r.findings) for r in results),
            "min_score": min((r.score for r in results), default=100),
        }
    }
    return json.dumps(data, indent=2)


def main() -> int:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="WebSocket Endpoint Security Linter",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Rules:
  WS01  Missing authentication in WebSocket handlers
  WS03  Dangerous operations (eval, exec, pickle on message data)
  WS04  SQL injection via message data
  WS05  Unsafe file operations with message data
  WS06  Sensitive data in broadcast/emit
  WS07  Hardcoded credentials
  WS09  Broadcast without room/target filtering
  WS10  Missing rate limiting
  WS11  FastAPI: accept without error handling
  WS12  FastAPI: missing disconnection handling
  WS13  Flask-SocketIO: missing namespace

Supported Frameworks:
  - FastAPI WebSockets
  - Flask-SocketIO
  - Django Channels
  - Raw websockets library

Examples:
  socketaudit app.py
  socketaudit --check --min-score 80 src/
  socketaudit --json . > report.json
        """
    )
    
    parser.add_argument('path', nargs='?', default='.', help='File or directory to scan')
    parser.add_argument('--check', action='store_true', help='Exit with code 1 if score below threshold')
    parser.add_argument('--min-score', type=int, default=70, help='Minimum passing score (default: 70)')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    parser.add_argument('--verbose', '-v', action='store_true', help='Show context and suggestions')
    parser.add_argument('--ignore', type=str, help='Comma-separated rules to ignore (e.g., WS09,WS13)')
    parser.add_argument('--severity', type=str, help='Minimum severity to report')
    parser.add_argument('--version', action='version', version=f'socketaudit {__version__}')
    
    args = parser.parse_args()
    
    path = Path(args.path)
    if not path.exists():
        print(f"Error: Path not found: {path}", file=sys.stderr)
        return 1
    
    # Find Python files
    files = find_python_files(path)
    if not files:
        print(f"No Python files found in {path}", file=sys.stderr)
        return 1
    
    # Parse ignore rules
    ignore_rules = set()
    if args.ignore:
        ignore_rules = {r.strip().upper() for r in args.ignore.split(',')}
    
    # Scan all files
    results = []
    for f in files:
        result = scan_file(f, ignore_rules)
        if result:
            results.append(result)
    
    if not results:
        print("No WebSocket code found in scanned files")
        return 0
    
    # Filter by severity if requested
    if args.severity:
        min_sev = Severity[args.severity.upper()]
        sev_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        min_idx = sev_order.index(min_sev)
        for r in results:
            r.findings = [f for f in r.findings if sev_order.index(f.severity) <= min_idx]
    
    # Output results
    if args.json:
        print(format_findings_json(results))
    else:
        print(format_findings_text(results, verbose=args.verbose))
    
    # Check mode
    if args.check:
        min_score = min((r.score for r in results), default=100)
        if min_score < args.min_score:
            return 1
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
