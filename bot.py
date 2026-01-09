import os
import re
import logging
import asyncio
import time
import secrets
from typing import Optional, Tuple, Dict
import base64
import multiprocessing as mp

from telegram import Update, InlineKeyboardMarkup, InlineKeyboardButton
from telegram.ext import Application, CommandHandler, MessageHandler, ContextTypes, filters, CallbackQueryHandler
from telegram.request import HTTPXRequest
from eth_account import Account
from eth_keys import keys
from eth_utils import keccak
try:
    import ethvanity as ETHV
    ETHVANITY_AVAILABLE = True
except Exception:
    ETHVANITY_AVAILABLE = False
try:
    from coincurve import PublicKey as CC_PublicKey
    COINCURVE_AVAILABLE = True
except Exception:
    COINCURVE_AVAILABLE = False
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet
try:
    from dotenv import load_dotenv
except Exception:
    def load_dotenv():
        return None

MAIN_INLINE = InlineKeyboardMarkup([
    [InlineKeyboardButton("Generate", callback_data="GEN"), InlineKeyboardButton("Status", callback_data="STATUS")],
    [InlineKeyboardButton("Terminate", callback_data="TERM"), InlineKeyboardButton("Settings", callback_data="SETTINGS")],
    [InlineKeyboardButton("Quick Address + Key", callback_data="QUICK")],
])

SETTINGS_MAIN_INLINE = InlineKeyboardMarkup([
    [InlineKeyboardButton("Rules", callback_data="SET_RULES"), InlineKeyboardButton("Display", callback_data="SET_DISPLAY")],
    [InlineKeyboardButton("Privacy", callback_data="SET_PRIVACY")],
    [InlineKeyboardButton("Back", callback_data="SET_BACK")],
])

RULES_INLINE = InlineKeyboardMarkup([
    [InlineKeyboardButton("Length: Exact 4", callback_data="RULES_LEN_E4"), InlineKeyboardButton("Length: Range 2–6", callback_data="RULES_LEN_R26")],
    [InlineKeyboardButton("Suffix: Required", callback_data="RULES_SFX_REQ"), InlineKeyboardButton("Suffix: Optional", callback_data="RULES_SFX_OPT")],
    [InlineKeyboardButton("Case: lower", callback_data="RULES_CASE_LOWER"), InlineKeyboardButton("Case: UPPER", callback_data="RULES_CASE_UPPER")],
    [InlineKeyboardButton("Hints: On", callback_data="RULES_HINTS_ON"), InlineKeyboardButton("Hints: Off", callback_data="RULES_HINTS_OFF")],
    [InlineKeyboardButton("Speed: Faster", callback_data="RULES_SPEED_FAST"), InlineKeyboardButton("Speed: Slower", callback_data="RULES_SPEED_SLOW")],
    [InlineKeyboardButton("Speed: Max", callback_data="RULES_SPEED_MAX")],
    [InlineKeyboardButton("Mode: Stop First", callback_data="RULES_MODE_STOP"), InlineKeyboardButton("Mode: Continuous", callback_data="RULES_MODE_CONT")],
    [InlineKeyboardButton("Back", callback_data="SET_BACK")],
])

DISPLAY_INLINE = InlineKeyboardMarkup([
    [InlineKeyboardButton("Emojis: On", callback_data="DISPLAY_EMOJI_ON"), InlineKeyboardButton("Emojis: Off", callback_data="DISPLAY_EMOJI_OFF")],
    [InlineKeyboardButton("Show (none): On", callback_data="DISPLAY_NONE_ON"), InlineKeyboardButton("Show (none): Off", callback_data="DISPLAY_NONE_OFF")],
    [InlineKeyboardButton("Stream Prefix Hits: On", callback_data="DISPLAY_STREAM_ON"), InlineKeyboardButton("Stream Prefix Hits: Off", callback_data="DISPLAY_STREAM_OFF")],
    [InlineKeyboardButton("Stream Prefix Hits: Summary", callback_data="DISPLAY_STREAM_SUMMARY")],
    [InlineKeyboardButton("Back", callback_data="SET_BACK")],
])

PRIVACY_INLINE = InlineKeyboardMarkup([
    [InlineKeyboardButton("Reveal: Encrypted", callback_data="PRIVACY_REVEAL_ENC"), InlineKeyboardButton("Reveal: Address Only", callback_data="PRIVACY_REVEAL_ADDR")],
    [InlineKeyboardButton("Reveal: Address + Key", callback_data="PRIVACY_REVEAL_BOTH")],
    [InlineKeyboardButton("Set Passphrase", callback_data="PRIVACY_SET_PASS")],
    [InlineKeyboardButton("Back", callback_data="SET_BACK")],
])

FOUND_INLINE = InlineKeyboardMarkup([
    [InlineKeyboardButton("Reveal Private Key", callback_data="REVEAL_KEY"), InlineKeyboardButton("Encrypt & Send", callback_data="REVEAL_ENC")],
    [InlineKeyboardButton("Back", callback_data="SET_BACK")],
])

JOBS: Dict[int, Dict[str, Optional[str]]] = {}
AWAITING_INPUT: Dict[int, bool] = {}
USER_SETTINGS: Dict[int, Dict[str, Dict[str, object]]] = {}
SETTINGS_MENU: Dict[int, Optional[str]] = {}
STOP_FLAGS: Dict[int, bool] = {}
GEN_STEP: Dict[int, Optional[str]] = {}

def get_settings(user_id: int) -> Dict[str, Dict[str, object]]:
    if user_id not in USER_SETTINGS:
        try:
            _workers_env = os.getenv("VANITY_WORKERS")
            _workers = int(_workers_env) if (_workers_env and int(_workers_env) > 0) else max(1, (os.cpu_count() or 4) * 2)
        except Exception:
            _workers = max(1, (os.cpu_count() or 4) * 2)
        USER_SETTINGS[user_id] = {
            "vanity": {
                "length_mode": "exact4",
                "require_suffix": True,
                "case": "lower",
                "show_hints": True,
                "workers": _workers,
                "continue_after_match": False,
            },
            "display": {
                "emojis": True,
                "show_none_suffix": True,
                "stream_prefix_hits_mode": "off",
            },
            "privacy": {
                "reveal": "both",
                "passphrase": None,
            },
        }
    return USER_SETTINGS[user_id]

def validate_parts(text: str, settings: Dict[str, Dict[str, object]]) -> Tuple[str, Optional[str]]:
    parts = text.strip().split()
    if len(parts) == 0:
        raise ValueError("Prefix is required.")
    if len(parts) > 2:
        raise ValueError("Provide only prefix or prefix + suffix separated by a single space.")
    prefix = parts[0].lower()
    suffix = parts[1].lower() if len(parts) == 2 else None

    mode = settings["vanity"]["length_mode"]
    if mode == "exact4":
        pattern = r"[0-9a-f]{4}"
    else:
        pattern = r"[0-9a-f]{2,6}"

    def is_valid(s: str) -> bool:
        return bool(re.fullmatch(pattern, s))

    if not is_valid(prefix):
        if mode == "exact4":
            raise ValueError("Invalid prefix. Use exactly 4 hex chars (0–9, a–f).")
        else:
            raise ValueError("Invalid prefix. Use 2–6 hex chars (0–9, a–f).")
    if settings["vanity"]["require_suffix"] and suffix is None:
        raise ValueError("Suffix is required.")
    if suffix is not None and not is_valid(suffix):
        if mode == "exact4":
            raise ValueError("Invalid suffix. Use exactly 4 hex chars (0–9, a–f).")
        else:
            raise ValueError("Invalid suffix. Use 2–6 hex chars (0–9, a–f).")
    return prefix, suffix

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text("Welcome! Choose an option:", reply_markup=MAIN_INLINE)

async def handle_generate(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    GEN_STEP[user_id] = None
    AWAITING_INPUT[user_id] = True
    s = get_settings(user_id)
    req = s["vanity"]["require_suffix"]
    exact = s["vanity"]["length_mode"] == "exact4"
    if s["vanity"]["show_hints"]:
        if req and exact:
            msg = (
                "Send the prefix and suffix you want.\n\n"
                "Examples:\n"
                "abcd ef12 → prefix + suffix\n\n"
                "Rules: exactly 4 hex characters each, separated by space."
            )
        elif req and not exact:
            msg = (
                "Send the prefix and suffix you want.\n\n"
                "Examples:\n"
                "abc 123 → prefix + suffix\n\n"
                "Rules: 2–6 hex characters each, separated by space."
            )
        elif not req and exact:
            msg = (
                "Send the prefix and optional suffix you want.\n\n"
                "Examples:\n"
                "abcd → prefix only\n"
                "abcd ef12 → prefix + suffix\n\n"
                "Rules: exactly 4 hex characters each, separated by space."
            )
        else:
            msg = (
                "Send the prefix and optional suffix you want.\n\n"
                "Examples:\n"
                "abc → prefix only\n"
                "abc 123 → prefix + suffix\n\n"
                "Rules: 2–6 hex characters each, separated by space."
            )
    else:
        msg = "Send prefix and suffix (space-separated)." if req else "Send prefix or prefix + suffix (space-separated)."
    await update.message.reply_text(msg, reply_markup=MAIN_INLINE)

async def handle_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    s = get_settings(user_id)
    job = JOBS.get(user_id)
    if job:
        prefix = job["prefix"]
        if job["suffix"]:
            suffix = job["suffix"]
        else:
            suffix = "(none)" if s["display"]["show_none_suffix"] else ""
        if job.get("found"):
            f = job["found"]
            if s["privacy"]["reveal"] == "both":
                text = (f"✅ Found address: {f['address']}\nPrivate key: {f['private_key']}" if s["display"]["emojis"] else f"Found address: {f['address']}\nPrivate key: {f['private_key']}")
                await update.message.reply_text(text, reply_markup=MAIN_INLINE)
                return
            else:
                text = (f"✅ Found address: {f['address']}" if s["display"]["emojis"] else f"Found address: {f['address']}")
                await update.message.reply_text(text, reply_markup=FOUND_INLINE)
                return
        else:
            cnt = JOBS[user_id].get("counter")
            start_ts = JOBS[user_id].get("start")
            cval = int(cnt.value) if cnt else 0
            elapsed = (time.time() - start_ts) if start_ts else 0.0
            rate = (cval / elapsed) if elapsed > 0 else 0.0
            tlen = len(prefix) + (len(job["suffix"]) if job["suffix"] else 0)
            expected = (16 ** tlen) if tlen > 0 else 1
            eta_sec = (expected / rate) if rate > 0 else None
            if eta_sec is None:
                eta_str = "estimating"
            elif eta_sec < 60:
                eta_str = f"{int(eta_sec)}s"
            elif eta_sec < 3600:
                eta_str = f"{int(eta_sec // 60)}m"
            else:
                eta_str = f"{int(eta_sec // 3600)}h"
            if s["display"]["emojis"]:
                text = f"🔄 Job running: prefix {prefix}, suffix {suffix}\nRate: {int(rate)}/s, Attempts: {cval}, ETA: {eta_str}"
            else:
                text = f"Job running: prefix {prefix}, suffix {suffix}\nRate: {int(rate)}/s, Attempts: {cval}, ETA: {eta_str}".strip()
        await update.message.reply_text(text, reply_markup=MAIN_INLINE)
    else:
        await update.message.reply_text("ℹ️ No active job." if s["display"]["emojis"] else "No active job.", reply_markup=MAIN_INLINE)

async def handle_terminate(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    job = JOBS.get(user_id)
    if job is not None:
        AWAITING_INPUT.pop(user_id, None)
        STOP_FLAGS[user_id] = True
        try:
            ts = job.get("tasks") or []
            for t in ts:
                t.cancel()
        except Exception:
            pass
        try:
            ev = job.get("mp_stop")
            if ev is not None:
                ev.set()
        except Exception:
            pass
        try:
            procs = job.get("procs") or []
            for p in procs:
                try:
                    p.terminate()
                except Exception:
                    pass
            for p in procs:
                try:
                    p.join(timeout=1)
                except Exception:
                    pass
        except Exception:
            pass
        JOBS.pop(user_id, None)
        s = get_settings(user_id)
        await update.message.reply_text("🛑 Job terminated." if s["display"]["emojis"] else "Job terminated.", reply_markup=MAIN_INLINE)
    else:
        s = get_settings(user_id)
        await update.message.reply_text("ℹ️ No active job to terminate." if s["display"]["emojis"] else "No active job to terminate.", reply_markup=MAIN_INLINE)

async def handle_settings(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    SETTINGS_MENU[user_id] = "MAIN"
    AWAITING_INPUT.pop(user_id, None)
    await update.message.reply_text("Choose a settings category:", reply_markup=SETTINGS_MAIN_INLINE)

async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    logging.exception("Unhandled exception", exc_info=context.error)

async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    text = update.message.text
    if text in {"Generate", "Status", "Terminate", "Settings"}:
        return
    menu = SETTINGS_MENU.get(user_id)
    if text == "Rules":
        SETTINGS_MENU[user_id] = "RULES"
        await update.message.reply_text("Rules:", reply_markup=RULES_INLINE)
        return
    if text == "Display":
        SETTINGS_MENU[user_id] = "DISPLAY"
        await update.message.reply_text("Display:", reply_markup=DISPLAY_INLINE)
        return
    if text == "Privacy":
        SETTINGS_MENU[user_id] = "PRIVACY"
        await update.message.reply_text("Privacy:", reply_markup=PRIVACY_INLINE)
        return
    if text == "Back":
        SETTINGS_MENU[user_id] = None
        await update.message.reply_text("Welcome! Choose an option:", reply_markup=MAIN_INLINE)
        return
    if menu == "RULES" and text in {"Length: Exact 4", "Length: Range 2–6", "Suffix: Required", "Suffix: Optional", "Case: lower", "Case: UPPER", "Hints: On", "Hints: Off", "Speed: Faster", "Speed: Slower"}:
        s = get_settings(user_id)
        if text == "Length: Exact 4":
            s["vanity"]["length_mode"] = "exact4"
        if text == "Length: Range 2–6":
            s["vanity"]["length_mode"] = "range26"
        if text == "Suffix: Required":
            s["vanity"]["require_suffix"] = True
        if text == "Suffix: Optional":
            s["vanity"]["require_suffix"] = False
        if text == "Case: lower":
            s["vanity"]["case"] = "lower"
        if text == "Case: UPPER":
            s["vanity"]["case"] = "upper"
        if text == "Hints: On":
            s["vanity"]["show_hints"] = True
        if text == "Hints: Off":
            s["vanity"]["show_hints"] = False
        if text == "Speed: Faster":
            w = int(s["vanity"].get("workers", 8))
            s["vanity"]["workers"] = min(64, max(1, w * 2))
        if text == "Speed: Slower":
            w = int(s["vanity"].get("workers", 8))
            s["vanity"]["workers"] = max(1, w // 2)
        if text == "Speed: Max":
            s["vanity"]["workers"] = min(64, max(1, (os.cpu_count() or 4) * 4))
        if text == "Mode: Stop First":
            s["vanity"]["continue_after_match"] = False
        if text == "Mode: Continuous":
            s["vanity"]["continue_after_match"] = True
        await update.message.reply_text("Updated.", reply_markup=RULES_INLINE)
        return
    if menu == "DISPLAY" and text in {"Emojis: On", "Emojis: Off", "Show (none): On", "Show (none): Off", "Stream Prefix Hits: On", "Stream Prefix Hits: Off", "Stream Prefix Hits: Summary"}:
        s = get_settings(user_id)
        if text == "Emojis: On":
            s["display"]["emojis"] = True
        if text == "Emojis: Off":
            s["display"]["emojis"] = False
        if text == "Show (none): On":
            s["display"]["show_none_suffix"] = True
        if text == "Show (none): Off":
            s["display"]["show_none_suffix"] = False
        if text == "Stream Prefix Hits: On":
            s["display"]["stream_prefix_hits_mode"] = "on"
        if text == "Stream Prefix Hits: Off":
            s["display"]["stream_prefix_hits_mode"] = "off"
        if text == "Stream Prefix Hits: Summary":
            s["display"]["stream_prefix_hits_mode"] = "summary"
        await update.message.reply_text("Updated.", reply_markup=DISPLAY_INLINE)
        return
    if menu == "PRIVACY" and text in {"Reveal: Encrypted", "Reveal: Address Only", "Reveal: Address + Key", "Set Passphrase"}:
        s = get_settings(user_id)
        if text == "Reveal: Encrypted":
            s["privacy"]["reveal"] = "encrypted"
            await update.message.reply_text("Updated.", reply_markup=PRIVACY_INLINE)
            return
        if text == "Reveal: Address Only":
            s["privacy"]["reveal"] = "address"
            await update.message.reply_text("Updated.", reply_markup=PRIVACY_INLINE)
            return
        if text == "Reveal: Address + Key":
            s["privacy"]["reveal"] = "both"
            await update.message.reply_text("Updated.", reply_markup=PRIVACY_INLINE)
            return
        if text == "Set Passphrase":
            SETTINGS_MENU[user_id] = "SET_PASSPHRASE"
            await update.message.reply_text("Send passphrase:", reply_markup=PRIVACY_INLINE)
            return
    if menu == "SET_PASSPHRASE":
        s = get_settings(user_id)
        s["privacy"]["passphrase"] = text
        SETTINGS_MENU[user_id] = "PRIVACY"
        await update.message.reply_text("Passphrase set.", reply_markup=PRIVACY_INLINE)
        return
    if not AWAITING_INPUT.get(user_id):
        s = get_settings(user_id)
        if s["vanity"]["show_hints"]:
            exact = s["vanity"]["length_mode"] == "exact4"
            req = s["vanity"]["require_suffix"]
            if exact and req:
                msg = "Press Generate first to start, then send prefix and suffix in the format: abcd ef12 (hex only, exactly 4 each)."
            elif exact and not req:
                msg = "Press Generate first to start, then send prefix or prefix + suffix in the format: abcd or abcd ef12 (hex only, exactly 4 each)."
            elif not exact and req:
                msg = "Press Generate first to start, then send prefix and suffix in the format: abc 123 (hex only, 2–6 each)."
            else:
                msg = "Press Generate first to start, then send prefix or prefix + suffix in the format: abc or abc 123 (hex only, 2–6 each)."
        else:
            msg = "Press Generate first, then send prefix and suffix." if s["vanity"]["require_suffix"] else "Press Generate first, then send prefix or prefix + suffix."
        await update.message.reply_text(msg, reply_markup=MAIN_INLINE)
        return
    try:
        s = get_settings(user_id)
        prefix, suffix = validate_parts(text, s)
        if s["vanity"]["case"] == "upper":
            prefix = prefix.upper()
            suffix = suffix.upper() if suffix else None
        else:
            prefix = prefix.lower()
            suffix = suffix.lower() if suffix else None
        JOBS[user_id] = {"prefix": prefix, "suffix": suffix}
        AWAITING_INPUT.pop(user_id, None)
        sfx = suffix if suffix else ("(none)" if s["display"]["show_none_suffix"] else "")
        if s["display"]["emojis"]:
            msg = f"✅ Job started with prefix {prefix}" + (f" and suffix {sfx}" if sfx else "")
        else:
            msg = f"Job started with prefix {prefix}" + (f" and suffix {sfx}" if sfx else "")
        await update.message.reply_text(msg, reply_markup=MAIN_INLINE)
        await start_generation(user_id, update.effective_chat.id, prefix, suffix, context)
    except ValueError as e:
        await update.message.reply_text(str(e), reply_markup=MAIN_INLINE)

 
 
def _cpu_worker(prefix: str, suffix: Optional[str], case_lower: bool, continuous: bool, stop_event: mp.Event, result_queue: mp.Queue, stream_queue: mp.Queue, counter: mp.Value) -> None:
    local = 0
    while not stop_event.is_set():
        priv = os.urandom(32)
        if COINCURVE_AVAILABLE:
            pub65 = CC_PublicKey.from_secret(priv).format(compressed=False)
            pub = pub65[1:]
        else:
            pk = keys.PrivateKey(priv)
            pub = pk.public_key.to_bytes()
        h = keccak(pub)
        addr = "0x" + h[-20:].hex()
        if not case_lower:
            addr = addr.upper()
        sfx = suffix
        try:
            if sfx is None and addr[2:].startswith(prefix):
                stream_queue.put(("prefix", addr))
        except Exception:
            pass
        local += 1
        if local >= 4096:
            try:
                counter.value += local
            except Exception:
                pass
            local = 0
        if addr[2:].startswith(prefix) and (sfx is None or addr[2:].endswith(sfx)):
            try:
                result_queue.put(("0x" + priv.hex(), addr))
            except Exception:
                pass
            try:
                stream_queue.put(("full", "0x" + priv.hex(), addr))
            except Exception:
                pass
            if not continuous:
                try:
                    stop_event.set()
                except Exception:
                    pass
                break
    if local:
        try:
            counter.value += local
        except Exception:
            pass

async def start_generation(user_id: int, chat_id: int, prefix: str, suffix: Optional[str], context: ContextTypes.DEFAULT_TYPE) -> None:
    STOP_FLAGS[user_id] = False
    s = get_settings(user_id)
    workers = int(s["vanity"].get("workers", os.cpu_count() or 4))
    case_lower = s["vanity"]["case"] != "upper"
    stop_event = mp.Event()
    result_queue: mp.Queue = mp.Queue()
    stream_queue: mp.Queue = mp.Queue()
    counter = mp.Value('Q', 0, lock=False)
    procs = []
    continuous = bool(s["vanity"].get("continue_after_match", False))
    for _ in range(max(1, workers)):
        p = mp.Process(target=_cpu_worker, args=(prefix, suffix, case_lower, continuous, stop_event, result_queue, stream_queue, counter))
        p.daemon = True
        p.start()
        procs.append(p)
    JOBS[user_id]["procs"] = procs
    JOBS[user_id]["mp_stop"] = stop_event
    JOBS[user_id]["mp_queue"] = result_queue
    JOBS[user_id]["stream_queue"] = stream_queue
    JOBS[user_id]["counter"] = counter
    JOBS[user_id]["start"] = time.time()
    def derive(passphrase: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200000)
        return base64.urlsafe_b64encode(kdf.derive(passphrase.encode()))
    def encrypt_blob(passphrase: str, payload: str) -> Tuple[str, str]:
        salt = secrets.token_bytes(16)
        key = derive(passphrase, salt)
        f = Fernet(key)
        ct = f.encrypt(payload.encode())
        return base64.b64encode(salt).decode(), ct.decode()
    async def watcher():
        loop = asyncio.get_running_loop()
        while True:
            try:
                res = await loop.run_in_executor(None, result_queue.get)
            except Exception:
                break
            if res is None:
                break
            try:
                priv_hex, addr = res
            except Exception:
                continue
            JOBS[user_id]["found"] = {"address": addr, "private_key": priv_hex}
            s2 = get_settings(user_id)
            cont = bool(s2["vanity"].get("continue_after_match", False))
            if not cont:
                STOP_FLAGS[user_id] = True
                if not JOBS[user_id].get("found_sent"):
                    if s2["privacy"]["reveal"] == "both":
                        t = (f"✅ Prefix and suffix hit: {addr}\nPrivate key: {priv_hex}" if s2["display"]["emojis"] else f"Prefix and suffix hit: {addr}\nPrivate key: {priv_hex}")
                        await context.bot.send_message(chat_id=chat_id, text=t, reply_markup=MAIN_INLINE)
                    else:
                        text = (f"✅ Found address: {addr}" if s2["display"]["emojis"] else f"Found address: {addr}")
                        await context.bot.send_message(chat_id=chat_id, text=text, reply_markup=FOUND_INLINE)
                try:
                    stop_event.set()
                except Exception:
                    pass
                break
        if stop_event.is_set():
            for p in procs:
                try:
                    p.terminate()
                except Exception:
                    pass
            for p in procs:
                try:
                    p.join(timeout=1)
                except Exception:
                    pass
    async def streamer():
        last_sent = 0.0
        last_summary = 0.0
        sum_count = 0
        last_addr = None
        summary_interval = 10.0
        loop = asyncio.get_running_loop()
        while not stop_event.is_set():
            try:
                item = await loop.run_in_executor(None, stream_queue.get)
            except Exception:
                break
            if stop_event.is_set():
                break
            try:
                tag = item[0]
            except Exception:
                continue
            if tag == "stop":
                break
            if tag == "full":
                try:
                    priv_hex = item[1]
                    addr = item[2]
                except Exception:
                    break
                try:
                    s2 = get_settings(user_id)
                    text = (f"✅ Prefix and suffix hit: {addr}\nPrivate key: {priv_hex}" if s2["display"]["emojis"] else f"Prefix and suffix hit: {addr}\nPrivate key: {priv_hex}")
                    JOBS[user_id]["found"] = {"address": addr, "private_key": priv_hex}
                    JOBS[user_id]["found_sent"] = True
                    await context.bot.send_message(chat_id=chat_id, text=text, reply_markup=MAIN_INLINE)
                except Exception:
                    pass
                if not bool(s2["vanity"].get("continue_after_match", False)):
                    break
                if tag != "prefix":
                    continue
            try:
                addr = item[1]
            except Exception:
                continue
            s2 = get_settings(user_id)
            mode = s2["display"].get("stream_prefix_hits_mode", "off")
            if mode == "off":
                continue
            now = time.time()
            if mode == "on":
                if now - last_sent < 1.0:
                    continue
                last_sent = now
                try:
                    text = (f"📍 Prefix hit: {addr}" if s2["display"]["emojis"] else f"Prefix hit: {addr}")
                    await context.bot.send_message(chat_id=chat_id, text=text, reply_markup=MAIN_INLINE)
                except Exception:
                    pass
            elif mode == "summary":
                sum_count += 1
                last_addr = addr
                if now - last_summary >= summary_interval:
                    last_summary = now
                    try:
                        base = f"Prefix hits: {sum_count}"
                        if last_addr:
                            base += f"\nLast: {last_addr}"
                        text = ("📈 " + base if s2["display"]["emojis"] else base)
                        await context.bot.send_message(chat_id=chat_id, text=text, reply_markup=MAIN_INLINE)
                    except Exception:
                        pass
                    sum_count = 0
    task = asyncio.create_task(watcher())
    stream_task = asyncio.create_task(streamer())
    JOBS[user_id]["tasks"] = [task, stream_task]

async def handle_button(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    q = update.callback_query
    user_id = q.from_user.id
    chat_id = update.effective_chat.id
    data = q.data
    s = get_settings(user_id)
    try:
        await q.answer()
    except Exception:
        pass
    if data == "GEN":
        GEN_STEP[user_id] = None
        AWAITING_INPUT[user_id] = True
        req = s["vanity"]["require_suffix"]
        exact = s["vanity"]["length_mode"] == "exact4"
        if s["vanity"]["show_hints"]:
            if req and exact:
                msg = (
                    "Send the prefix and suffix you want.\n\n"
                    "Examples:\n"
                    "abcd ef12 → prefix + suffix\n\n"
                    "Rules: exactly 4 hex characters each, separated by space."
                )
            elif req and not exact:
                msg = (
                    "Send the prefix and suffix you want.\n\n"
                    "Examples:\n"
                    "abc 123 → prefix + suffix\n\n"
                    "Rules: 2–6 hex characters each, separated by space."
                )
            elif not req and exact:
                msg = (
                    "Send the prefix and optional suffix you want.\n\n"
                    "Examples:\n"
                    "abcd → prefix only\n"
                    "abcd ef12 → prefix + suffix\n\n"
                    "Rules: exactly 4 hex characters each, separated by space."
                )
            else:
                msg = (
                    "Send the prefix and optional suffix you want.\n\n"
                    "Examples:\n"
                    "abc → prefix only\n"
                    "abc 123 → prefix + suffix\n\n"
                    "Rules: 2–6 hex characters each, separated by space."
                )
        else:
            msg = "Send prefix and suffix (space-separated)." if req else "Send prefix or prefix + suffix (space-separated)."
        await context.bot.send_message(chat_id=chat_id, text=msg, reply_markup=MAIN_INLINE)
        return
    if data == "STATUS":
        job = JOBS.get(user_id)
        if job:
            prefix = job["prefix"]
            if job["suffix"]:
                suffix = job["suffix"]
            else:
                suffix = "(none)" if s["display"]["show_none_suffix"] else ""
            if job.get("found"):
                f = job["found"]
                if s["privacy"]["reveal"] == "both":
                    text = (f"✅ Found address: {f['address']}\nPrivate key: {f['private_key']}" if s["display"]["emojis"] else f"Found address: {f['address']}\nPrivate key: {f['private_key']}")
                    await context.bot.send_message(chat_id=chat_id, text=text, reply_markup=MAIN_INLINE)
                    return
                else:
                    text = (f"✅ Found address: {f['address']}" if s["display"]["emojis"] else f"Found address: {f['address']}")
                    await context.bot.send_message(chat_id=chat_id, text=text, reply_markup=FOUND_INLINE)
                    return
            else:
                cnt = JOBS[user_id].get("counter")
                start_ts = JOBS[user_id].get("start")
                cval = int(cnt.value) if cnt else 0
                elapsed = (time.time() - start_ts) if start_ts else 0.0
                rate = (cval / elapsed) if elapsed > 0 else 0.0
                tlen = len(prefix) + (len(job["suffix"]) if job["suffix"] else 0)
                expected = (16 ** tlen) if tlen > 0 else 1
                eta_sec = (expected / rate) if rate > 0 else None
                if eta_sec is None:
                    eta_str = "estimating"
                elif eta_sec < 60:
                    eta_str = f"{int(eta_sec)}s"
                elif eta_sec < 3600:
                    eta_str = f"{int(eta_sec // 60)}m"
                else:
                    eta_str = f"{int(eta_sec // 3600)}h"
                if s["display"]["emojis"]:
                    text = f"🔄 Job running: prefix {prefix}, suffix {suffix}\nRate: {int(rate)}/s, Attempts: {cval}, ETA: {eta_str}"
                else:
                    text = f"Job running: prefix {prefix}, suffix {suffix}\nRate: {int(rate)}/s, Attempts: {cval}, ETA: {eta_str}".strip()
            await context.bot.send_message(chat_id=chat_id, text=text, reply_markup=MAIN_INLINE)
        else:
            await context.bot.send_message(chat_id=chat_id, text=("ℹ️ No active job." if s["display"]["emojis"] else "No active job."), reply_markup=MAIN_INLINE)
        return
    if data == "TERM":
        job = JOBS.get(user_id)
        if job is not None:
            AWAITING_INPUT.pop(user_id, None)
            STOP_FLAGS[user_id] = True
            try:
                ts = job.get("tasks") or []
                for t in ts:
                    t.cancel()
            except Exception:
                pass
            try:
                ev = job.get("mp_stop")
                if ev is not None:
                    ev.set()
            except Exception:
                pass
            try:
                mq = job.get("mp_queue")
                if mq is not None:
                    mq.put(None)
            except Exception:
                pass
            try:
                sq = job.get("stream_queue")
                if sq is not None:
                    sq.put(("stop", None))
            except Exception:
                pass
            try:
                procs = job.get("procs") or []
                for p in procs:
                    try:
                        p.terminate()
                    except Exception:
                        pass
                for p in procs:
                    try:
                        p.join(timeout=1)
                    except Exception:
                        pass
            except Exception:
                pass
            JOBS.pop(user_id, None)
            await context.bot.send_message(chat_id=chat_id, text=("🛑 Job terminated." if s["display"]["emojis"] else "Job terminated."), reply_markup=MAIN_INLINE)
        else:
            await context.bot.send_message(chat_id=chat_id, text=("ℹ️ No active job to terminate." if s["display"]["emojis"] else "No active job to terminate."), reply_markup=MAIN_INLINE)
        return
    if data == "QUICK":
        try:
            acct = Account.create()
            addr = acct.address
            priv_hex = "0x" + acct.key.hex()
            if get_settings(user_id)["vanity"]["case"] == "upper":
                addr = addr.upper()
                priv_hex = priv_hex.upper()
            text = (f"✅ Quick address: {addr}\nPrivate key: {priv_hex}" if s["display"]["emojis"] else f"Quick address: {addr}\nPrivate key: {priv_hex}")
            await context.bot.send_message(chat_id=chat_id, text=text, reply_markup=MAIN_INLINE)
        except Exception:
            await context.bot.send_message(chat_id=chat_id, text=("❌ Quick generation failed" if s["display"]["emojis"] else "Quick generation failed"), reply_markup=MAIN_INLINE)
        return
    if data == "SETTINGS":
        SETTINGS_MENU[user_id] = "MAIN"
        AWAITING_INPUT.pop(user_id, None)
        await context.bot.send_message(chat_id=chat_id, text="Choose a settings category:", reply_markup=SETTINGS_MAIN_INLINE)
        return
    if data == "SET_RULES":
        SETTINGS_MENU[user_id] = "RULES"
        await context.bot.send_message(chat_id=chat_id, text="Rules:", reply_markup=RULES_INLINE)
        return
    if data == "SET_DISPLAY":
        SETTINGS_MENU[user_id] = "DISPLAY"
        await context.bot.send_message(chat_id=chat_id, text="Display:", reply_markup=DISPLAY_INLINE)
        return
    if data == "SET_PRIVACY":
        SETTINGS_MENU[user_id] = "PRIVACY"
        await context.bot.send_message(chat_id=chat_id, text="Privacy:", reply_markup=PRIVACY_INLINE)
        return
    if data == "SET_BACK":
        SETTINGS_MENU[user_id] = None
        await context.bot.send_message(chat_id=chat_id, text="Welcome! Choose an option:", reply_markup=MAIN_INLINE)
        return
    if data == "REVEAL_KEY":
        f = (JOBS.get(user_id) or {}).get("found")
        if not f:
            await context.bot.send_message(chat_id=chat_id, text=("ℹ️ No match yet." if s["display"]["emojis"] else "No match yet."), reply_markup=MAIN_INLINE)
            return
        t = (f"🔑 Private key: {f['private_key']}" if s["display"]["emojis"] else f"Private key: {f['private_key']}")
        await context.bot.send_message(chat_id=chat_id, text=t, reply_markup=MAIN_INLINE)
        return
    if data == "REVEAL_ENC":
        f = (JOBS.get(user_id) or {}).get("found")
        if not f:
            await context.bot.send_message(chat_id=chat_id, text=("ℹ️ No match yet." if s["display"]["emojis"] else "No match yet."), reply_markup=MAIN_INLINE)
            return
        p = s["privacy"].get("passphrase")
        if not p:
            await context.bot.send_message(chat_id=chat_id, text="Set passphrase in Settings > Privacy", reply_markup=PRIVACY_INLINE)
            return
        try:
            salt = secrets.token_bytes(16)
            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200000)
            key = base64.urlsafe_b64encode(kdf.derive(p.encode()))
            fernet = Fernet(key)
            payload = f["address"] + "\n" + f["private_key"]
            ct = fernet.encrypt(payload.encode()).decode()
            salt_b64 = base64.b64encode(salt).decode()
            text = ("✅ Encrypted keys:\n" + ct + "\nSalt:" + salt_b64) if s["display"]["emojis"] else ("Encrypted keys:\n" + ct + "\nSalt:" + salt_b64)
            await context.bot.send_message(chat_id=chat_id, text=text, reply_markup=MAIN_INLINE)
        except Exception:
            await context.bot.send_message(chat_id=chat_id, text=("❌ Encryption failed" if s["display"]["emojis"] else "Encryption failed"), reply_markup=MAIN_INLINE)
        return
    if data == "RULES_LEN_E4":
        s["vanity"]["length_mode"] = "exact4"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_LEN_R26":
        s["vanity"]["length_mode"] = "range26"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_SFX_REQ":
        s["vanity"]["require_suffix"] = True
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_SFX_OPT":
        s["vanity"]["require_suffix"] = False
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_CASE_LOWER":
        s["vanity"]["case"] = "lower"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_CASE_UPPER":
        s["vanity"]["case"] = "upper"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_HINTS_ON":
        s["vanity"]["show_hints"] = True
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_HINTS_OFF":
        s["vanity"]["show_hints"] = False
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_SPEED_FAST":
        w = int(s["vanity"].get("workers", 8))
        s["vanity"]["workers"] = min(64, max(1, w * 2))
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_SPEED_SLOW":
        w = int(s["vanity"].get("workers", 8))
        s["vanity"]["workers"] = max(1, w // 2)
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_SPEED_MAX":
        try:
            wc = os.cpu_count() or 4
        except Exception:
            wc = 4
        s["vanity"]["workers"] = min(64, max(1, wc * 4))
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_MODE_STOP":
        s["vanity"]["continue_after_match"] = False
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_MODE_CONT":
        s["vanity"]["continue_after_match"] = True
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_SPEED_MAX":
        s["vanity"]["workers"] = min(64, max(1, (os.cpu_count() or 4) * 4))
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_MODE_STOP":
        s["vanity"]["continue_after_match"] = False
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "RULES_MODE_CONT":
        s["vanity"]["continue_after_match"] = True
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=RULES_INLINE)
        return
    if data == "DISPLAY_EMOJI_ON":
        s["display"]["emojis"] = True
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=DISPLAY_INLINE)
        return
    if data == "DISPLAY_EMOJI_OFF":
        s["display"]["emojis"] = False
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=DISPLAY_INLINE)
        return
    if data == "DISPLAY_NONE_ON":
        s["display"]["show_none_suffix"] = True
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=DISPLAY_INLINE)
        return
    if data == "DISPLAY_NONE_OFF":
        s["display"]["show_none_suffix"] = False
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=DISPLAY_INLINE)
        return
    if data == "DISPLAY_STREAM_ON":
        s["display"]["stream_prefix_hits_mode"] = "on"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=DISPLAY_INLINE)
        return
    if data == "DISPLAY_STREAM_OFF":
        s["display"]["stream_prefix_hits_mode"] = "off"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=DISPLAY_INLINE)
        return
    if data == "DISPLAY_STREAM_SUMMARY":
        s["display"]["stream_prefix_hits_mode"] = "summary"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=DISPLAY_INLINE)
        return
    if data == "PRIVACY_REVEAL_ENC":
        s["privacy"]["reveal"] = "encrypted"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=PRIVACY_INLINE)
        return
    if data == "PRIVACY_REVEAL_ADDR":
        s["privacy"]["reveal"] = "address"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=PRIVACY_INLINE)
        return
    if data == "PRIVACY_REVEAL_BOTH":
        s["privacy"]["reveal"] = "both"
        await context.bot.send_message(chat_id=chat_id, text="Updated.", reply_markup=PRIVACY_INLINE)
        return
    if data == "PRIVACY_SET_PASS":
        SETTINGS_MENU[user_id] = "SET_PASSPHRASE"
        await context.bot.send_message(chat_id=chat_id, text="Send passphrase:", reply_markup=PRIVACY_INLINE)
        return
    await context.bot.send_message(chat_id=chat_id, text="Unsupported action.", reply_markup=MAIN_INLINE)

def main() -> None:
    load_dotenv()
    logging.basicConfig(level=logging.INFO)
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    if not token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN environment variable is not set.")
    request = HTTPXRequest(read_timeout=30, connect_timeout=30, write_timeout=30)
    app = Application.builder().token(token).request(request).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CallbackQueryHandler(handle_button))
    app.add_handler(MessageHandler(filters.Regex("^Generate$"), handle_generate))
    app.add_handler(MessageHandler(filters.Regex("^Status$"), handle_status))
    app.add_handler(MessageHandler(filters.Regex("^Terminate$"), handle_terminate))
    app.add_handler(MessageHandler(filters.Regex("^Settings$"), handle_settings))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))
    app.add_error_handler(error_handler)
    app.run_polling()

if __name__ == "__main__":
    main()

