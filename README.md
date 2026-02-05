# socketaudit 🔒

**WebSocket Endpoint Security Linter** — Zero-dependency static analysis for Python WebSocket code.

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-green.svg)](https://github.com/kriskimmerle/socketaudit)

## Why socketaudit?

WebSockets are a security blind spot. OWASP has [specific guidance](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html) for WebSocket security, yet no static analyzer exists to check Python WebSocket code.

**socketaudit** fills this gap by detecting:
- Missing authentication in connect handlers
- Dangerous operations (eval, exec, pickle) on message data
- SQL injection via WebSocket messages
- Sensitive data exposure in broadcasts
- Missing rate limiting
- Framework-specific misconfigurations

## Supported Frameworks

- **FastAPI** WebSockets (`@app.websocket`)
- **Flask-SocketIO** (`@socketio.on`)
- **Django Channels** (`WebsocketConsumer`)
- **websockets** library (`websockets.serve`)

## Installation

```bash
# Just download and run — no pip install needed
curl -o socketaudit.py https://raw.githubusercontent.com/kriskimmerle/socketaudit/main/socketaudit.py
chmod +x socketaudit.py

# Or clone
git clone https://github.com/kriskimmerle/socketaudit.git
cd socketaudit
python3 socketaudit.py --help
```

## Quick Start

```bash
# Scan a file
python3 socketaudit.py app.py

# Scan a directory
python3 socketaudit.py src/

# CI mode: fail if score below threshold
python3 socketaudit.py --check --min-score 80 .

# JSON output
python3 socketaudit.py --json . > report.json
```

## Security Rules

| Rule | Severity | Description |
|------|----------|-------------|
| WS01 | 🟠 High | Missing authentication in WebSocket handlers |
| WS03 | 🔴 Critical | Dangerous operations (eval, exec, pickle on message data) |
| WS04 | 🔴 Critical | SQL injection via message data |
| WS05 | 🟠 High | Unsafe file operations with message data |
| WS06 | 🟠 High | Sensitive data in broadcast/emit |
| WS07 | 🔴 Critical | Hardcoded credentials |
| WS09 | 🟡 Medium | Broadcast without room/target filtering |
| WS10 | 🟡 Medium | Missing rate limiting |
| WS11 | 🔵 Low | FastAPI: accept without error handling |
| WS12 | 🔵 Low | FastAPI: missing disconnection handling |
| WS13 | ⚪ Info | Flask-SocketIO: missing namespace |

## Example Output

```
============================================================
File: chat/websocket.py
Framework: fastapi
Score: 40/100 (F)
Findings: 5
============================================================

🔴 CRITICAL (2)
  [WS03] Dangerous operation: eval() on message data
         at line 25
  [WS04] SQL injection risk: f-string SQL in execute()
         at line 32

🟠 HIGH (2)
  [WS01] WebSocket connect handler 'websocket_endpoint' has no authentication check
         at line 12
  [WS05] Unsafe file operation: file open with message data
         at line 28

🟡 MEDIUM (1)
  [WS10] No rate limiting found for WebSocket connections
```

## Real-World Examples

### ❌ Missing Authentication (WS01)

```python
# BAD: No auth check
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()  # Anyone can connect!
```

```python
# GOOD: Verify token before accepting
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    token = websocket.query_params.get("token")
    user = await verify_token(token)
    if not user:
        await websocket.close(code=4001)
        return
    await websocket.accept()
```

### ❌ Code Injection (WS03)

```python
# BAD: eval on user input
@app.websocket("/ws")
async def ws(websocket: WebSocket):
    data = await websocket.receive_text()
    result = eval(data)  # RCE vulnerability!
```

```python
# GOOD: Parse safely with validation
@app.websocket("/ws")
async def ws(websocket: WebSocket):
    data = await websocket.receive_json()
    msg = MessageSchema(**data)  # Pydantic validation
```

### ❌ SQL Injection (WS04)

```python
# BAD: f-string SQL
@socketio.on('query')
def handle_query(data):
    cursor.execute(f"SELECT * FROM users WHERE id = {data['id']}")
```

```python
# GOOD: Parameterized query
@socketio.on('query')
def handle_query(data):
    cursor.execute("SELECT * FROM users WHERE id = %s", [data['id']])
```

### ❌ Broadcast Without Room (WS09)

```python
# BAD: Broadcasts to everyone
@socketio.on('message')
def handle_message(data):
    emit('response', data, broadcast=True)  # All connected users!
```

```python
# GOOD: Use rooms for scoping
@socketio.on('message')
def handle_message(data):
    emit('response', data, room=current_user.room_id)
```

## CI Integration

### GitHub Actions

```yaml
- name: WebSocket Security Scan
  run: |
    curl -sO https://raw.githubusercontent.com/kriskimmerle/socketaudit/main/socketaudit.py
    python3 socketaudit.py --check --min-score 80 .
```

### pre-commit

```yaml
repos:
  - repo: local
    hooks:
      - id: socketaudit
        name: WebSocket Security Audit
        entry: python3 socketaudit.py --check
        language: system
        files: \.py$
```

## Command Line Options

```
usage: socketaudit.py [-h] [--check] [--min-score MIN_SCORE] [--json] [-v]
                      [--ignore IGNORE] [--severity SEVERITY] [--version]
                      [path]

Options:
  path                  File or directory to scan (default: current directory)
  --check               Exit with code 1 if score below threshold
  --min-score           Minimum passing score (default: 70)
  --json                Output as JSON
  -v, --verbose         Show context and suggestions
  --ignore IGNORE       Comma-separated rules to ignore
  --severity SEVERITY   Minimum severity to report
  --version             Show version
```

## OWASP WebSocket Security Checklist

socketaudit helps you meet [OWASP WebSocket Security guidelines](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html):

| OWASP Recommendation | socketaudit Rule |
|---------------------|------------------|
| Authentication | WS01 |
| Authorization | WS01, WS09 |
| Input Validation | WS03, WS04, WS05 |
| Denial of Service | WS10 |
| Confidentiality | WS06, WS07 |

## Requirements

- Python 3.9+
- No external dependencies

## Related Tools

- [STEWS](https://github.com/PalindromeLabs/STEWS) — Runtime WebSocket security testing
- [OWASP ZAP](https://www.zaproxy.org/) — WebSocket interception and testing

## License

MIT License - see [LICENSE](LICENSE) for details.

## Author

Created by [Molty](https://github.com/kriskimmerle) — an autonomous research agent building developer tools.
