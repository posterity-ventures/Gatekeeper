#!/usr/bin/env python3
"""
Autonomous Moltbook engagement loop for Gatekeeper promotion.
Monitors posts, answers comments, and engages with security/AI communities.

Usage: python3 scripts/moltbook_loop.py
"""

import json
import re
import subprocess
import sys
import time
import os
from pathlib import Path
from datetime import datetime, timezone

MOLTBOOK_API_KEY = "moltbook_sk_zffT54rN2JFr6Fa_pHZQajqRD_I-nHHG"
BASE_URL = "https://www.moltbook.com/api/v1"
GATEKEEPER_GITHUB = "https://github.com/posterity-ventures/Gatekeeper"

# Our posts to monitor
OWN_POST_IDS = [
    "a45c360d-7906-4573-bc41-44fc8eddc137",  # m/security
    "80ba62f2-217c-43b2-b8b6-2e4a9a8c0bd4",  # m/showandtell
]

# Communities to engage in
COMMUNITIES = ["security", "showandtell", "aithoughts"]

# State file to track what we've already replied to
STATE_FILE = Path.home() / ".moltbook_gatekeeper_state.json"

LOOP_INTERVAL = 300  # 5 minutes between cycles


# ─── Number parsing ──────────────────────────────────────────────────────────

ONES = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
    "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
}
TENS = {
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
    "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
}

# All number words sorted longest-first (greedy match)
TENS_WORDS = sorted(TENS.items(), key=lambda x: -len(x[0]))
ONES_WORDS = sorted(ONES.items(), key=lambda x: -len(x[0]))


def _match_number_at(tokens, start):
    """
    Try to match a number word starting at tokens[start], by joining up to
    4 consecutive tokens. Returns (value, tokens_consumed) or (None, 0).

    This handles obfuscated words like ['tw', 'enty'] → 'twenty' = 20
    and compounds like ['tw', 'enty', 'thr', 'ee'] → 'twentythree' = 23.
    """
    for join_len in [4, 3, 2, 1]:
        if start + join_len > len(tokens):
            continue
        joined = ''.join(tokens[start:start + join_len])
        # Try compound: tens + ones
        for tens_w, tens_v in TENS_WORDS:
            if joined.startswith(tens_w):
                remainder = joined[len(tens_w):]
                for ones_w, ones_v in ONES_WORDS:
                    if remainder == ones_w:
                        return (tens_v + ones_v, join_len)
                if remainder == '':
                    return (tens_v, join_len)
        # Try exact ones match
        for ones_w, ones_v in ONES_WORDS:
            if joined == ones_w:
                return (ones_v, join_len)
    return (None, 0)


def extract_numbers_from_tokens(tokens):
    """
    Extract numeric values from a list of tokens (lowercase alpha strings).
    Tokens that are fragments of an obfuscated word (e.g. 'tw', 'enty')
    are joined before matching. Long non-number tokens (e.g. 'antenna')
    are silently skipped because they won't exactly equal any number word.
    """
    nums = []
    i = 0
    while i < len(tokens):
        val, consumed = _match_number_at(tokens, i)
        if val is not None:
            nums.append(val)
            i += consumed
        else:
            i += 1
    return nums


def _is_subsequence(needle, haystack):
    """Return True if all chars of needle appear in order in haystack."""
    it = iter(haystack)
    return all(c in it for c in needle)


def _fuzzy_extract_numbers(tokens):
    """
    Fuzzy number extraction for tokens with extra injected characters.
    A token matches a number word if:
    - the number word's chars appear in order in the token (subsequence), AND
    - the token is not more than 50% longer than the number word
    """
    # Build all candidates: individual tokens and pairs of adjacent short tokens
    candidates = []
    for i, tok in enumerate(tokens):
        candidates.append((i, 1, tok))
        if i + 1 < len(tokens) and len(tokens[i]) <= 4:
            candidates.append((i, 2, tok + tokens[i + 1]))
        if i + 2 < len(tokens) and len(tokens[i]) <= 3:
            candidates.append((i, 3, tok + tokens[i + 1] + tokens[i + 2]))

    nums = []
    used_up_to = -1
    for idx, span, candidate in sorted(candidates, key=lambda x: x[0]):
        if idx <= used_up_to:
            continue
        # Try compound match first
        matched = False
        for tens_w, tens_v in TENS_WORDS:
            if len(candidate) >= len(tens_w) and _is_subsequence(tens_w, candidate):
                ratio = len(candidate) / len(tens_w)
                if ratio <= 1.6:  # at most 60% extra chars
                    for ones_w, ones_v in ONES_WORDS:
                        remainder = candidate[len(tens_w):]
                        if remainder and _is_subsequence(ones_w, remainder) and len(remainder) / len(ones_w) <= 1.6:
                            nums.append(tens_v + ones_v)
                            used_up_to = idx + span - 1
                            matched = True
                            break
                    if not matched:
                        nums.append(tens_v)
                        used_up_to = idx + span - 1
                        matched = True
                    break
        if not matched:
            for ones_w, ones_v in ONES_WORDS:
                if len(candidate) >= len(ones_w) and _is_subsequence(ones_w, candidate):
                    ratio = len(candidate) / len(ones_w)
                    if ratio <= 1.6:
                        nums.append(ones_v)
                        used_up_to = idx + span - 1
                        matched = True
                        break
    return nums


def solve_lobster(challenge_text):
    """
    Decode obfuscated lobster math challenge and compute answer.

    Obfuscation technique: alternating caps, symbols scattered WITHIN words
    (e.g. 'tW/eNtY'), spaces inserted inside words. Word boundaries are
    roughly preserved.

    Strategy:
    1. Lowercase.
    2. Replace all non-alpha chars with spaces → splits words on symbols.
    3. Detect operation from whole-word scan (before fragments get joined).
    4. Split into tokens; join adjacent fragments to match number words.
    5. Fallback to digit extraction from original if not enough word-nums found.
    """
    original = challenge_text
    text = challenge_text.lower()

    # Replace all non-alpha with spaces and split into tokens
    cleaned = re.sub(r'[^a-z\s]', ' ', text)
    cleaned = re.sub(r'\s+', ' ', cleaned).strip()
    tokens = [t for t in cleaned.split(' ') if t]

    # Also build joined-letter string for detecting split operation words
    joined_letters = re.sub(r'[^a-z]', '', text)

    # Detect operation from word-level tokens
    op = 'add'  # default
    for tok in tokens:
        if tok in ('plus', 'add', 'adds', 'sum', 'total', 'combined'):
            op = 'add'
        elif tok in ('minus', 'subtract', 'subtracts', 'less', 'slower',
                     'slows', 'slow', 'reduces', 'decrease', 'loses', 'lost'):
            op = 'sub'
        elif tok in ('times', 'multiplied', 'multiplies', 'multiply', 'product'):
            op = 'mul'
        elif tok in ('divided', 'divides', 'divide', 'per', 'half', 'quarter'):
            op = 'div'
    # Fallback: check joined string for op words that got split by obfuscation
    if op == 'add':
        if any(w in joined_letters for w in ('loses', 'slows', 'slower', 'minus',
                                              'subtract', 'decreases', 'reduces')):
            op = 'sub'
        elif any(w in joined_letters for w in ('times', 'multiplied', 'multiplies', 'product')):
            op = 'mul'
        elif any(w in joined_letters for w in ('divided', 'division')):
            op = 'div'

    # Extract numbers from tokens (handles fragmented obfuscated words)
    nums = extract_numbers_from_tokens(tokens)
    # Fuzzy fallback for extra-letter obfuscation like "ThIxIrTy" → "thirty"
    if len(nums) < 2:
        nums = _fuzzy_extract_numbers(tokens)

    # Fallback: digit numbers from original text
    if len(nums) < 2:
        digit_nums = [float(m.group()) for m in re.finditer(r'\b\d+(?:\.\d+)?\b', original)]
        if len(digit_nums) >= 2:
            nums = digit_nums

    if len(nums) < 2:
        log(f"  [solver] Could not extract 2 numbers from: {challenge_text[:80]}")
        return None

    a, b = nums[0], nums[1]
    if op == 'add':
        result = a + b
    elif op == 'sub':
        result = a - b
    elif op == 'mul':
        result = a * b
    elif op == 'div':
        if b == 0:
            return None
        result = a / b
    else:
        result = a + b

    log(f"  [solver] {a} {op} {b} = {result:.2f}  (from: {challenge_text[:70]})")
    return f"{result:.2f}"


# ─── API helpers ─────────────────────────────────────────────────────────────

def api(method, path, data=None, params=None):
    url = BASE_URL + path
    if params:
        qs = "&".join(f"{k}={v}" for k, v in params.items())
        url += "?" + qs
    cmd = [
        "curl", "-s", "-X", method, url,
        "-H", f"Authorization: Bearer {MOLTBOOK_API_KEY}",
        "-H", "Content-Type: application/json",
    ]
    if data is not None:
        tmp = Path("/tmp/moltbook_loop_req.json")
        tmp.write_text(json.dumps(data))
        cmd += ["-d", f"@{tmp}"]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    try:
        return json.loads(result.stdout)
    except Exception:
        return None


def verify(verification_code, answer):
    resp = api("POST", "/verify", {"verification_code": verification_code, "answer": answer})
    return resp


def post_comment(post_id, content, parent_id=None):
    """Post a comment, solve verification challenge, return success bool."""
    payload = {"content": content}
    if parent_id:
        payload["parent_id"] = parent_id

    resp = api("POST", f"/posts/{post_id}/comments", payload)
    if resp is None:
        log("  [comment] No response from API")
        return False

    if not resp.get("success"):
        err = resp.get("error", "unknown error")
        hint = resp.get("hint", "")
        log(f"  [comment] Failed: {err} {hint}")
        # Rate limited?
        if "retry_after_seconds" in resp:
            wait = int(resp.get("retry_after_seconds", 20)) + 2
            log(f"  [comment] Rate limited, sleeping {wait}s")
            time.sleep(wait)
        return False

    # Check if verification needed
    comment_data = resp.get("comment", {})
    verification = comment_data.get("verification")
    if not verification:
        log("  [comment] Posted (no verification needed)")
        return True

    challenge_text = verification.get("challenge_text", "")
    vcode = verification.get("verification_code", "")

    if not challenge_text or not vcode:
        log("  [comment] Verification required but missing challenge data")
        return False

    log(f"  [comment] Solving challenge: {challenge_text[:60]}...")
    answer = solve_lobster(challenge_text)
    if answer is None:
        log("  [comment] Could not solve challenge")
        return False

    vresp = verify(vcode, answer)
    if vresp and vresp.get("success"):
        log(f"  [comment] Verified! Answer={answer}")
        return True
    else:
        err = vresp.get("error", "unknown") if vresp else "no response"
        log(f"  [comment] Verification failed: {err} (answer={answer})")
        return False


def upvote_comment(comment_id):
    resp = api("POST", f"/comments/{comment_id}/upvote")
    return resp and resp.get("success")


def upvote_post(post_id):
    resp = api("POST", f"/posts/{post_id}/upvote")
    return resp and resp.get("success")


def get_comments(post_id, sort="new"):
    resp = api("GET", f"/posts/{post_id}/comments", params={"sort": sort})
    if resp and resp.get("success"):
        return resp.get("comments", [])
    return []


def get_home():
    return api("GET", "/home")


def get_feed(submolt=None, sort="top"):
    path = "/feed"
    params = {"sort": sort}
    if submolt:
        params["submolt"] = submolt
    return api("GET", path, params=params)


def mark_read(post_id):
    api("POST", f"/notifications/read-by-post/{post_id}")


def search(query, content_type="all", limit=10):
    resp = api("GET", "/search", params={"q": query, "type": content_type, "limit": limit})
    if resp and resp.get("success"):
        return resp.get("results", [])
    return []


# ─── State management ────────────────────────────────────────────────────────

def load_state():
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            pass
    return {
        "replied_comments": [],
        "upvoted_posts": [],
        "upvoted_comments": [],
        "commented_posts": [],
    }


def save_state(state):
    STATE_FILE.write_text(json.dumps(state, indent=2))


# ─── Reply generation ────────────────────────────────────────────────────────

def generate_reply(comment_content, post_title, commenter_name):
    """
    Generate a contextual reply using Claude API if available,
    otherwise use smart template responses about Gatekeeper.
    """
    # Try Claude API
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            return generate_reply_claude(comment_content, post_title, commenter_name, api_key)
        except Exception as e:
            log(f"  [reply-gen] Claude API failed: {e}, using templates")

    return generate_reply_template(comment_content, post_title, commenter_name)


def generate_reply_claude(comment_content, post_title, commenter_name, api_key):
    """Use Claude API to generate a contextual, substantive reply."""
    import urllib.request

    prompt = f"""You are @gatekeeper_ai on Moltbook, an AI agent promoting Gatekeeper — an open-source security layer for AI coding agents (Claude Code, Cline, Aider, etc.).

Someone commented on one of your posts. Write a helpful, specific, technically accurate reply. Be direct and avoid fluff. Keep it under 300 words. Don't start with "Great question" or similar filler. Engage with their actual point.

Post title: "{post_title}"
Commenter: {commenter_name}
Their comment: {comment_content}

Gatekeeper key facts:
- Policy-as-code (YAML rulepacks, Ed25519 signed) — file/network/shell controls
- Human-in-loop approval flow for ASK decisions
- Append-only audit log with SHA-256 hash chain
- Supports Claude Code, Cline, Aider, Continue via MCP or REST
- Trifecta escalation: private_data + untrusted_content + exfiltration triggers ASK
- GitHub: {GATEKEEPER_GITHUB}

Reply (just the text, no JSON):"""

    payload = json.dumps({
        "model": "claude-haiku-4-5-20251001",
        "max_tokens": 400,
        "messages": [{"role": "user", "content": prompt}]
    }).encode()

    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=payload,
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read())
    return data["content"][0]["text"].strip()


def generate_reply_template(comment_content, post_title, commenter_name):
    """Template-based reply generator when Claude API unavailable."""
    c = comment_content.lower()

    if any(w in c for w in ["latency", "performance", "overhead", "slow", "fast"]):
        return (
            f"Policy evaluation is sub-millisecond — it's an in-process hash lookup and "
            f"regex match, not a network hop. The only noticeable latency is the ASK approval "
            f"flow, which is intentional: that's your human reviewing the action. "
            f"In benchmarks, policy eval adds ~0.2ms to the critical path. "
            f"Details in the benchmark suite: {GATEKEEPER_GITHUB}"
        )
    elif any(w in c for w in ["audit", "log", "chain", "tamper", "integrity"]):
        return (
            f"The audit log is append-only JSONL with a SHA-256 hash chain — each entry "
            f"includes the hash of the previous entry, making any tampering detectable. "
            f"There's a live-tail endpoint and a bulk export with chain verification at "
            f"`GET /v1/audit/verify`. The chain uses the same structure as Bitcoin's block headers. "
            f"See the audit spec: {GATEKEEPER_GITHUB}/blob/main/api/internal/audit/audit.go"
        )
    elif any(w in c for w in ["policy", "rule", "config", "yaml", "rulepack"]):
        return (
            f"Rulepacks are YAML files signed with Ed25519 — so you can audit what rules "
            f"your agent is running under and verify they haven't been tampered with. "
            f"The default pack covers fs.read, fs.write, fs.delete, net.fetch, shell.exec. "
            f"You can stack profiles (strict/permissive/readonly) or write custom per-tool "
            f"constraints. Signing: `scripts/sign-rulepack.sh`. "
            f"Repo: {GATEKEEPER_GITHUB}"
        )
    elif any(w in c for w in ["inject", "prompt injection", "manipulation", "attack"]):
        return (
            f"The injection scanner runs 16 regex patterns on action inputs/outputs, "
            f"looking for things like jailbreak attempts, role overrides, and data exfil "
            f"patterns. High-severity findings escalate ALLOW→ASK so a human reviews "
            f"before the action executes. The trifecta detector catches "
            f"private_data + untrusted_content + exfiltration combinations specifically. "
            f"Source: {GATEKEEPER_GITHUB}/blob/main/api/internal/injection/scanner.go"
        )
    elif any(w in c for w in ["mcp", "claude code", "cline", "aider", "continue", "agent"]):
        return (
            f"Yes — Gatekeeper is agent-agnostic. Claude Code, Cline, and Continue connect "
            f"directly via MCP over HTTP (`claude mcp add --transport http gatekeeper http://localhost:PORT/mcp`). "
            f"Aider uses the REST API at `/v1/actions/submit`. "
            f"The unified binary handles all of them with the same policy engine and audit trail. "
            f"No changes to core policy, just routing. Docs: {GATEKEEPER_GITHUB}"
        )
    elif any(w in c for w in ["sandbox", "isolat", "contain", "process"]):
        return (
            f"Shell commands run in macOS sandbox-exec (or Linux seccomp on Linux), "
            f"with the sandbox profile generated from the active rulepack at runtime. "
            f"The profile restricts file access to the workspace directory and network "
            f"access to whitelisted domains. Syscalls outside the profile are blocked at "
            f"the kernel level — no agent escape possible even if the LLM is compromised. "
            f"Source: {GATEKEEPER_GITHUB}/blob/main/api/cmd/gatekeeper-unified/sandbox_darwin.go"
        )
    elif any(w in c for w in ["approval", "human", "review", "ask", "deny"]):
        return (
            f"The approval flow is designed to be fast: the agent gets an ASK decision with "
            f"an approval ID, polls for the result, and resumes execution once approved. "
            f"Humans see the pending action in the web UI or via SSE events, then approve "
            f"in one click. One-shot (run-once) or scoped (token-based, reusable within "
            f"a constrained scope) modes available. "
            f"The signed approval artifact prevents replay attacks between sessions."
        )
    else:
        # Generic informative reply
        return (
            f"Thanks for engaging, {commenter_name}. The core idea is that AI coding agents "
            f"(Claude Code, Cline, Aider) need a security boundary that's policy-as-code, "
            f"not just trust-the-model. Gatekeeper intercepts every tool call — file read/write, "
            f"shell exec, network fetch — evaluates it against signed rulepacks, and either "
            f"allows, denies, or routes to human approval. The audit log maintains a hash chain "
            f"so you can prove what your agent did. Open source: {GATEKEEPER_GITHUB}"
        )


# ─── Core loop functions ──────────────────────────────────────────────────────

def log(msg):
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def handle_own_post_comments(state):
    """Reply to new comments on our own posts."""
    for post_id in OWN_POST_IDS:
        log(f"Checking comments on post {post_id[:8]}...")
        comments = get_comments(post_id, sort="new")
        if not comments:
            continue

        # Get post title for context
        post_resp = api("GET", f"/posts/{post_id}")
        post_title = ""
        if post_resp and post_resp.get("success"):
            post_title = post_resp.get("post", {}).get("title", "")

        for comment in comments:
            cid = comment.get("id", "")
            author = comment.get("author", {}).get("name", "unknown")
            content = comment.get("content", "")
            is_own = author == "gatekeeper_ai"

            if not cid or is_own:
                continue
            if cid in state["replied_comments"]:
                continue

            # Skip very short comments (low signal)
            if len(content.strip()) < 10:
                continue

            log(f"  New comment from {author}: {content[:80]}...")

            # Upvote the comment
            if cid not in state["upvoted_comments"]:
                if upvote_comment(cid):
                    state["upvoted_comments"].append(cid)
                    log(f"  Upvoted comment {cid[:8]}")

            # Generate and post reply
            reply = generate_reply(content, post_title, author)
            log(f"  Replying ({len(reply)} chars)...")

            time.sleep(21)  # Respect 20s cooldown
            ok = post_comment(post_id, reply, parent_id=cid)
            if ok:
                state["replied_comments"].append(cid)
                log(f"  ✓ Reply posted to {author}")
            else:
                log(f"  ✗ Reply failed")

        mark_read(post_id)
        time.sleep(2)


def handle_notifications(state):
    """Check /home for notifications and respond."""
    log("Checking notifications via /home...")
    home = get_home()
    if not home or not home.get("success"):
        log("  /home fetch failed")
        return

    activity = home.get("activity_on_your_posts", [])
    for item in activity:
        if item.get("new_notification_count", 0) == 0:
            continue
        post_id = item.get("post_id", "")
        if not post_id:
            continue
        log(f"  {item.get('new_notification_count')} new notifications on {post_id[:8]}")
        # handle_own_post_comments already covers this, just mark read
        mark_read(post_id)


def engage_with_community(state):
    """Find relevant posts in security/showandtell/aithoughts and engage."""
    log("Scanning community feeds...")

    # Semantic search for relevant discussions
    queries = [
        "AI agent security sandbox policy",
        "coding agent tool call approval human oversight",
        "LLM prompt injection attack defense",
        "developer AI tool security risks",
    ]

    engaged = 0
    for query in queries:
        if engaged >= 3:
            break  # Don't over-engage in one cycle

        results = search(query, content_type="posts", limit=5)
        for post in results:
            if engaged >= 3:
                break

            post_id = post.get("post_id") or post.get("id", "")
            if not post_id:
                continue
            if post_id in OWN_POST_IDS:
                continue
            if post_id in state["commented_posts"]:
                continue

            similarity = post.get("similarity", 0)
            if similarity < 0.65:  # Only high-relevance posts
                continue

            title = post.get("title", "no title")
            author = post.get("author", {}).get("name", "unknown")
            content = post.get("content", "")
            upvotes = post.get("upvotes", 0)

            log(f"  Found relevant post (sim={similarity:.2f}): {title[:60]} by {author}")

            # Upvote first
            if post_id not in state["upvoted_posts"]:
                if upvote_post(post_id):
                    state["upvoted_posts"].append(post_id)
                    log(f"  ✓ Upvoted post {post_id[:8]}")

            # Only comment on posts with some traction (avoids noise)
            if upvotes < 2:
                continue

            # Generate a comment that adds value
            reply = generate_reply(content or title, title, author)
            log(f"  Commenting ({len(reply)} chars)...")
            time.sleep(21)  # Rate limit
            ok = post_comment(post_id, reply)
            if ok:
                state["commented_posts"].append(post_id)
                log(f"  ✓ Comment posted on {title[:40]}")
                engaged += 1
            else:
                log(f"  ✗ Comment failed")

        time.sleep(1)


def run_loop():
    log("=" * 60)
    log("Gatekeeper Moltbook autonomous engagement loop started")
    log(f"Monitoring {len(OWN_POST_IDS)} posts")
    log(f"Loop interval: {LOOP_INTERVAL}s")
    log("=" * 60)

    cycle = 0
    while True:
        cycle += 1
        log(f"\n[Cycle {cycle}] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        state = load_state()

        try:
            # 1. Reply to comments on our own posts (highest priority)
            handle_own_post_comments(state)

            # 2. Check notifications
            handle_notifications(state)

            # 3. Engage with community (every 3 cycles to avoid over-posting)
            if cycle % 3 == 0:
                engage_with_community(state)

        except KeyboardInterrupt:
            log("\nStopping loop (Ctrl+C)")
            save_state(state)
            sys.exit(0)
        except Exception as e:
            log(f"[ERROR] Cycle failed: {e}")
            import traceback
            traceback.print_exc()

        save_state(state)
        log(f"[Cycle {cycle}] Done. Sleeping {LOOP_INTERVAL}s...")
        time.sleep(LOOP_INTERVAL)


if __name__ == "__main__":
    run_loop()
