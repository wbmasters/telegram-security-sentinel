# -*- coding: utf-8 -*-
"""
Telegram Security Sentinel - Telegram Kontrollü Akıllı Güvenlik Ajanı

Windows kurulum:
    pip install opencv-python numpy python-telegram-bot psutil requests sounddevice
    # Profesyonel insan algılama için önerilir:
    pip install ultralytics

Çalıştırma:
    python guvenlik.py

Telegram komutları:
    /start /status /health /arm /disarm /photo /video /audio /records /daily /cleanup
    /audio 35 /audio_level /audio_devices
    /sound_alarm on|off
    /sound_sensitivity low|normal|high
    /mode home|away|night|silent
    /sensitivity low|normal|high
    /detect person|hybrid|motion
    /zone on|off
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
import threading
import time
import wave
from dataclasses import dataclass
from datetime import datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional, Any

import cv2
import numpy as np
import psutil
import requests
try:
    import sounddevice as sd  # type: ignore
except Exception:
    sd = None
from telegram import ReplyKeyboardMarkup, Update
from telegram.constants import ParseMode
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

# =============================================================================
# SABİT AYARLAR
# =============================================================================


APP_NAME = "Telegram Security Sentinel"
CAMERA_INDEX = 0
CAMERA_NAME = "Ana Kamera"
FRAME_WIDTH = 640
FRAME_HEIGHT = 480
FPS = 15.0

BASE_DIR = Path(__file__).resolve().parent

def load_dotenv_file(path: Path = BASE_DIR / ".env") -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\'\""))

load_dotenv_file()

TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "")
ALLOWED_CHAT_ID = os.getenv("ALLOWED_CHAT_ID", "")

DATA_DIR = BASE_DIR / "security_data_pro"
RECORDINGS_DIR = DATA_DIR / "recordings"
AUDIO_DIR = DATA_DIR / "audio"
SNAPSHOTS_DIR = DATA_DIR / "snapshots"
LOGS_DIR = DATA_DIR / "logs"
DB_PATH = DATA_DIR / "security.db"
CONFIG_PATH = DATA_DIR / "runtime_config.json"

for folder in [DATA_DIR, RECORDINGS_DIR, AUDIO_DIR, SNAPSHOTS_DIR, LOGS_DIR]:
    folder.mkdir(parents=True, exist_ok=True)

DEFAULT_CONFIG = {
    "armed": False,
    "mode": "away",                 # home, away, night, silent
    "detect_mode": "hybrid",         # person, hybrid, motion
    "sensitivity": "normal",         # low, normal, high
    "zone_enabled": False,
    "zone": [80, 60, 560, 420],       # x1,y1,x2,y2
    "motion_cooldown": 75,
    "motion_min_area": 900,
    "motion_threshold": 30,
    "person_confidence": 0.45,
    "manual_video_seconds": 15,
    "motion_video_seconds": 12,
    "retention_days": 10,
    "max_storage_mb": 4096,
    "send_video_on_alert": True,
    "send_photo_on_alert": True,
    "sound_alarm_enabled": True,
    "sound_record_seconds": 35,
    "manual_audio_seconds": 35,
    "sound_cooldown": 120,
    "sound_threshold": 0.035,
    "sound_sustain_seconds": 1.2,
    "audio_sample_rate": 16000,
    "audio_device": "",
}

MODE_PROFILES = {
    "home":   {"detect_mode": "person", "motion_cooldown": 180, "person_confidence": 0.60, "send_video_on_alert": False},
    "away":   {"detect_mode": "hybrid", "motion_cooldown": 75,  "person_confidence": 0.45, "send_video_on_alert": True},
    "night":  {"detect_mode": "hybrid", "motion_cooldown": 60,  "person_confidence": 0.40, "send_video_on_alert": True},
    "silent": {"detect_mode": "person", "motion_cooldown": 300, "person_confidence": 0.70, "send_video_on_alert": False},
}

SENSITIVITY_PROFILES = {
    "low":    {"motion_min_area": 1800, "motion_threshold": 45, "person_confidence": 0.60},
    "normal": {"motion_min_area": 900,  "motion_threshold": 30, "person_confidence": 0.45},
    "high":   {"motion_min_area": 450,  "motion_threshold": 20, "person_confidence": 0.35},
}

# =============================================================================
# LOGGING
# =============================================================================

logger = logging.getLogger("sentinel-pro")
logger.setLevel(logging.INFO)
logger.handlers.clear()
fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
file_handler = RotatingFileHandler(LOGS_DIR / "sentinel.log", maxBytes=3_000_000, backupCount=5, encoding="utf-8")
file_handler.setFormatter(fmt)
console_handler = logging.StreamHandler()
console_handler.setFormatter(fmt)
logger.addHandler(file_handler)
logger.addHandler(console_handler)

# =============================================================================
# CONFIG
# =============================================================================

class RuntimeConfig:
    def __init__(self, path: Path = CONFIG_PATH):
        self.path = path
        self.lock = threading.RLock()
        self.data = DEFAULT_CONFIG.copy()
        self.load()

    def load(self) -> None:
        with self.lock:
            if self.path.exists():
                try:
                    loaded = json.loads(self.path.read_text(encoding="utf-8"))
                    self.data.update({k: v for k, v in loaded.items() if k in DEFAULT_CONFIG})
                except Exception:
                    logger.exception("Config okunamadı, varsayılanlar kullanılacak")
            self.save()

    def save(self) -> None:
        with self.lock:
            self.path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")

    def get(self, key: str, default: Any = None) -> Any:
        with self.lock:
            return self.data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        with self.lock:
            self.data[key] = value
            self.save()

    def update(self, values: dict[str, Any]) -> None:
        with self.lock:
            self.data.update(values)
            self.save()

# =============================================================================
# DB
# =============================================================================

def db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db_connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                camera_name TEXT NOT NULL,
                created_at TEXT NOT NULL,
                message TEXT DEFAULT '',
                snapshot_path TEXT DEFAULT '',
                video_path TEXT DEFAULT '',
                audio_path TEXT DEFAULT '',
                motion_score REAL DEFAULT 0,
                person_confidence REAL DEFAULT 0,
                detect_mode TEXT DEFAULT '',
                sent_to_telegram INTEGER DEFAULT 0
            )
            """
        )
        # Eski DB dosyalarında audio_path kolonu yoksa güvenli şekilde ekle.
        cols = {row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
        if "audio_path" not in cols:
            conn.execute("ALTER TABLE events ADD COLUMN audio_path TEXT DEFAULT ''")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC)")


def add_event(event_type: str, message: str = "", snapshot_path: str | Path = "", video_path: str | Path = "", audio_path: str | Path = "", motion_score: float = 0.0, person_confidence: float = 0.0, detect_mode: str = "", sent: bool = False) -> int:
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO events(event_type, camera_name, created_at, message, snapshot_path, video_path, audio_path,
                               motion_score, person_confidence, detect_mode, sent_to_telegram)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (event_type, CAMERA_NAME, created_at, message, str(snapshot_path), str(video_path), str(audio_path), motion_score, person_confidence, detect_mode, int(sent)),
        )
        return int(cur.lastrowid)


def latest_events(limit: int = 10) -> str:
    with db_connect() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    if not rows:
        return "Kayıtlı olay yok."
    lines = []
    for r in rows:
        extra = ""
        if r["person_confidence"]:
            extra = f" | kişi %{r['person_confidence']*100:.0f}"
        elif r["motion_score"]:
            extra = f" | hareket %{r['motion_score']:.0f}"
        lines.append(f"#{r['id']} | {r['created_at']} | {r['event_type']}{extra} | {r['message']}")
    return "\n".join(lines)


def daily_summary() -> str:
    since = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    with db_connect() as conn:
        rows = conn.execute("SELECT event_type, COUNT(*) c FROM events WHERE created_at >= ? GROUP BY event_type", (since,)).fetchall()
        last = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
    counts = {r["event_type"]: r["c"] for r in rows}
    total = sum(counts.values())
    return (
        "📅 *Son 24 Saat Özeti*\n\n"
        f"Toplam olay: {total}\n"
        f"İnsan alarmı: {counts.get('person', 0)}\n"
        f"Hibrit alarm: {counts.get('hybrid', 0)}\n"
        f"Hareket alarmı: {counts.get('motion', 0)}\n"
        f"Ses alarmı: {counts.get('sound', 0)}\n"
        f"Manuel ses: {counts.get('manual_audio', 0)}\n"
        f"Manuel fotoğraf: {counts.get('manual_photo', 0)}\n"
        f"Manuel video: {counts.get('manual_video', 0)}\n"
        f"Son olay: {last['created_at'] + ' / ' + last['event_type'] if last else 'yok'}"
    )

# =============================================================================
# CAMERA / DETECTION
# =============================================================================

class CameraManager:
    def __init__(self, index: int):
        self.index = index
        self.cap: Optional[cv2.VideoCapture] = None
        self.lock = threading.RLock()
        self.online = False
        self.last_frame_hash: Optional[float] = None
        self.frozen_count = 0
        self.last_ok_at = 0.0

    def open(self) -> bool:
        with self.lock:
            if self.cap is not None and self.online:
                return True
            cap = cv2.VideoCapture(self.index)
            if not cap.isOpened():
                self.cap = None
                self.online = False
                return False
            cap.set(cv2.CAP_PROP_FRAME_WIDTH, FRAME_WIDTH)
            cap.set(cv2.CAP_PROP_FRAME_HEIGHT, FRAME_HEIGHT)
            cap.set(cv2.CAP_PROP_FPS, FPS)
            self.cap = cap
            self.online = True
            self.last_ok_at = time.monotonic()
            return True

    def read(self) -> Optional[np.ndarray]:
        with self.lock:
            if self.cap is None or not self.online:
                return None
            ok, frame = self.cap.read()
            if not ok:
                self.online = False
                return None
            self.last_ok_at = time.monotonic()
            small = cv2.resize(frame, (32, 24))
            h = float(np.mean(small))
            if self.last_frame_hash is not None and abs(h - self.last_frame_hash) < 0.02:
                self.frozen_count += 1
            else:
                self.frozen_count = 0
            self.last_frame_hash = h
            return frame.copy()

    def frozen(self) -> bool:
        return self.frozen_count > int(FPS * 10)

    def close(self) -> None:
        with self.lock:
            if self.cap:
                self.cap.release()
            self.cap = None
            self.online = False

    def reconnect(self) -> bool:
        self.close()
        time.sleep(0.5)
        return self.open()

@dataclass
class MotionResult:
    detected: bool
    score: float
    duration: float

class MotionDetector:
    def __init__(self, cfg: RuntimeConfig):
        self.cfg = cfg
        self.subtractor = self.make_subtractor()
        self.motion_since: Optional[float] = None
        self.last_threshold = cfg.get("motion_threshold")

    def make_subtractor(self):
        return cv2.createBackgroundSubtractorMOG2(history=500, varThreshold=int(self.cfg.get("motion_threshold")))

    def detect(self, frame: Optional[np.ndarray]) -> MotionResult:
        threshold = int(self.cfg.get("motion_threshold"))
        if threshold != self.last_threshold:
            self.subtractor = self.make_subtractor()
            self.last_threshold = threshold
        if frame is None:
            self.motion_since = None
            return MotionResult(False, 0.0, 0.0)
        f = crop_zone(frame, self.cfg)
        gray = cv2.cvtColor(f, cv2.COLOR_BGR2GRAY)
        gray = cv2.GaussianBlur(gray, (21, 21), 0)
        mask = self.subtractor.apply(gray)
        mask = cv2.erode(mask, None, iterations=2)
        mask = cv2.dilate(mask, None, iterations=2)
        contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        max_area = max((cv2.contourArea(c) for c in contours), default=0.0)
        min_area = int(self.cfg.get("motion_min_area"))
        detected = max_area >= min_area
        now = time.monotonic()
        if detected and self.motion_since is None:
            self.motion_since = now
        if not detected:
            self.motion_since = None
        duration = now - self.motion_since if self.motion_since is not None else 0.0
        score = min(100.0, (max_area / max(min_area, 1)) * 25.0)
        return MotionResult(detected, score, duration)

@dataclass
class PersonDetection:
    found: bool
    confidence: float
    boxes: list[tuple[int, int, int, int, float]]
    engine: str

class PersonDetector:
    def __init__(self):
        self.engine = "none"
        self.model = None
        self.hog = None
        self.load()

    def load(self) -> None:
        try:
            from ultralytics import YOLO  # type: ignore
            self.model = YOLO("yolov8n.pt")
            self.engine = "yolo"
            logger.info("YOLO person detector aktif")
            return
        except Exception as e:
            logger.warning("YOLO yok/başlatılamadı, HOG fallback kullanılacak: %s", e)
        try:
            self.hog = cv2.HOGDescriptor()
            self.hog.setSVMDetector(cv2.HOGDescriptor_getDefaultPeopleDetector())
            self.engine = "hog"
            logger.info("OpenCV HOG person detector aktif")
        except Exception:
            logger.exception("Person detector başlatılamadı")
            self.engine = "none"

    def detect(self, frame: Optional[np.ndarray], confidence_threshold: float) -> PersonDetection:
        if frame is None:
            return PersonDetection(False, 0.0, [], self.engine)
        f = crop_zone(frame, config)
        ox, oy = zone_offset(config)
        boxes: list[tuple[int, int, int, int, float]] = []
        if self.engine == "yolo" and self.model is not None:
            try:
                results = self.model.predict(f, classes=[0], conf=confidence_threshold, verbose=False)
                for r in results:
                    for b in r.boxes:
                        conf = float(b.conf[0])
                        x1, y1, x2, y2 = [int(v) for v in b.xyxy[0].tolist()]
                        boxes.append((x1 + ox, y1 + oy, x2 + ox, y2 + oy, conf))
            except Exception:
                logger.exception("YOLO algılama hatası")
        elif self.engine == "hog" and self.hog is not None:
            try:
                rects, weights = self.hog.detectMultiScale(f, winStride=(8, 8), padding=(8, 8), scale=1.05)
                for (x, y, w, h), weight in zip(rects, weights):
                    conf = min(1.0, max(0.0, float(weight) / 2.0))
                    if conf >= confidence_threshold:
                        boxes.append((int(x + ox), int(y + oy), int(x + w + ox), int(y + h + oy), conf))
            except Exception:
                logger.exception("HOG algılama hatası")
        best = max((b[4] for b in boxes), default=0.0)
        return PersonDetection(bool(boxes), best, boxes, self.engine)

def zone_offset(cfg: RuntimeConfig) -> tuple[int, int]:
    if not cfg.get("zone_enabled"):
        return 0, 0
    x1, y1, *_ = cfg.get("zone")
    return int(x1), int(y1)

def crop_zone(frame: np.ndarray, cfg: RuntimeConfig) -> np.ndarray:
    if not cfg.get("zone_enabled"):
        return frame
    h, w = frame.shape[:2]
    x1, y1, x2, y2 = [int(v) for v in cfg.get("zone")]
    x1, x2 = max(0, min(x1, w - 1)), max(1, min(x2, w))
    y1, y2 = max(0, min(y1, h - 1)), max(1, min(y2, h))
    if x2 <= x1 or y2 <= y1:
        return frame
    return frame[y1:y2, x1:x2]

def annotate_frame(frame: np.ndarray, cfg: RuntimeConfig, person: Optional[PersonDetection], label: str) -> np.ndarray:
    out = frame.copy()
    if cfg.get("zone_enabled"):
        x1, y1, x2, y2 = [int(v) for v in cfg.get("zone")]
        cv2.rectangle(out, (x1, y1), (x2, y2), (255, 180, 0), 2)
        cv2.putText(out, "WATCH ZONE", (x1 + 5, max(20, y1 - 8)), cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 180, 0), 2)
    if person:
        for x1, y1, x2, y2, conf in person.boxes:
            cv2.rectangle(out, (x1, y1), (x2, y2), (0, 255, 80), 2)
            cv2.putText(out, f"PERSON {conf*100:.0f}%", (x1, max(20, y1 - 8)), cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 255, 80), 2)
    cv2.putText(out, label, (12, 28), cv2.FONT_HERSHEY_SIMPLEX, 0.75, (0, 0, 255), 2)
    return out

def save_snapshot(frame: np.ndarray, prefix: str) -> Path:
    path = SNAPSHOTS_DIR / f"{prefix}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jpg"
    if not cv2.imwrite(str(path), frame):
        raise RuntimeError(f"Snapshot yazılamadı: {path}")
    return path

def record_clip(camera: CameraManager, seconds: int, prefix: str) -> Optional[Path]:
    if not camera.online and not camera.open():
        return None
    path = RECORDINGS_DIR / f"{prefix}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.mp4"
    writer = cv2.VideoWriter(str(path), cv2.VideoWriter_fourcc(*"mp4v"), FPS, (FRAME_WIDTH, FRAME_HEIGHT))
    if not writer.isOpened():
        return None
    frames = 0
    try:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            frame = camera.read()
            if frame is not None:
                if (frame.shape[1], frame.shape[0]) != (FRAME_WIDTH, FRAME_HEIGHT):
                    frame = cv2.resize(frame, (FRAME_WIDTH, FRAME_HEIGHT))
                writer.write(frame)
                frames += 1
            time.sleep(max(0.01, 1 / FPS))
    finally:
        writer.release()
    if frames == 0:
        path.unlink(missing_ok=True)
        return None
    return path


# =============================================================================
# AUDIO / SOUND DETECTION
# =============================================================================

SOUND_SENSITIVITY_PROFILES = {
    "low": 0.060,
    "normal": 0.035,
    "high": 0.020,
}

class AudioManager:
    def __init__(self, cfg: RuntimeConfig):
        self.cfg = cfg
        self.available = sd is not None
        self.last_level = 0.0
        self.sound_since: Optional[float] = None
        self.last_alert_at = 0.0
        self.recording_lock = threading.Lock()

    def sample_rate(self) -> int:
        return int(self.cfg.get("audio_sample_rate") or 16000)

    def device(self):
        dev = str(self.cfg.get("audio_device") or "").strip()
        if dev == "":
            return None
        try:
            return int(dev)
        except ValueError:
            return dev

    def list_devices_text(self) -> str:
        if sd is None:
            return "Mikrofon modülü yok. Kurulum: pip install sounddevice"
        try:
            return "🎙️ Mikrofon cihazları:\n" + str(sd.query_devices())[:3500]
        except Exception as e:
            return f"Mikrofon cihazları okunamadı: {e}"

    def measure_level(self, seconds: float = 1.0) -> float:
        if sd is None:
            return 0.0
        sr = self.sample_rate()
        frames = max(1, int(sr * seconds))
        try:
            data = sd.rec(frames, samplerate=sr, channels=1, dtype="float32", device=self.device())
            sd.wait()
            level = float(np.sqrt(np.mean(np.square(data))))
            self.last_level = level
            return level
        except Exception:
            logger.exception("Ses seviyesi ölçülemedi")
            self.available = False
            return 0.0

    def record_wav(self, seconds: int, prefix: str = "audio") -> Optional[Path]:
        if sd is None:
            return None
        seconds = max(31, min(int(seconds), 300))  # Kullanıcı isteği: 30 saniyeden fazla kayıt.
        if not self.recording_lock.acquire(blocking=False):
            logger.warning("Zaten ses kaydı alınıyor; yeni kayıt atlandı")
            return None
        try:
            sr = self.sample_rate()
            path = AUDIO_DIR / f"{prefix}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{seconds}s.wav"
            data = sd.rec(int(sr * seconds), samplerate=sr, channels=1, dtype="int16", device=self.device())
            sd.wait()
            with wave.open(str(path), "wb") as wf:
                wf.setnchannels(1)
                wf.setsampwidth(2)
                wf.setframerate(sr)
                wf.writeframes(data.tobytes())
            return path
        except Exception:
            logger.exception("Ses kaydı alınamadı")
            return None
        finally:
            self.recording_lock.release()

    def detect_sound(self) -> tuple[bool, float, float]:
        if not bool(self.cfg.get("sound_alarm_enabled")):
            self.sound_since = None
            return False, self.last_level, 0.0
        level = self.measure_level(0.25)
        threshold = float(self.cfg.get("sound_threshold") or 0.035)
        now = time.monotonic()
        if level >= threshold:
            if self.sound_since is None:
                self.sound_since = now
        else:
            self.sound_since = None
        duration = now - self.sound_since if self.sound_since is not None else 0.0
        return duration >= float(self.cfg.get("sound_sustain_seconds") or 1.2), level, duration

# =============================================================================
# STORAGE/HEALTH
# =============================================================================

def cleanup_files() -> tuple[int, float]:
    cutoff = datetime.now() - timedelta(days=int(config.get("retention_days")))
    deleted = 0
    freed = 0
    files = [p for root in [RECORDINGS_DIR, SNAPSHOTS_DIR, AUDIO_DIR] for p in root.rglob("*") if p.is_file()]
    for p in list(files):
        try:
            if datetime.fromtimestamp(p.stat().st_mtime) < cutoff:
                size = p.stat().st_size
                p.unlink()
                deleted += 1
                freed += size
                files.remove(p)
        except Exception:
            logger.exception("Temizlik hatası: %s", p)
    max_bytes = int(config.get("max_storage_mb")) * 1024 * 1024
    current = sum(p.stat().st_size for p in files if p.exists())
    if current > max_bytes:
        for p in sorted(files, key=lambda x: x.stat().st_mtime if x.exists() else 0):
            if current <= max_bytes:
                break
            if p.exists():
                size = p.stat().st_size
                p.unlink()
                deleted += 1
                freed += size
                current -= size
    return deleted, freed / (1024 * 1024)

def health_text(camera: CameraManager, person_detector: PersonDetector) -> str:
    disk = psutil.disk_usage(str(DATA_DIR.anchor or BASE_DIR))
    files = len([p for root in [RECORDINGS_DIR, SNAPSHOTS_DIR, AUDIO_DIR] for p in root.rglob("*") if p.is_file()])
    return (
        "🩺 *Health Check*\n\n"
        f"Kamera: {'ONLINE' if camera.online else 'OFFLINE'}\n"
        f"Kamera donma: {'EVET' if camera.frozen() else 'hayır'}\n"
        f"Person engine: `{person_detector.engine}`\n"
        f"Mikrofon: {'OK' if sd is not None else 'YOK'}\n"
        f"Mode: `{config.get('mode')}`\n"
        f"Detect: `{config.get('detect_mode')}`\n"
        f"Sensitivity: `{config.get('sensitivity')}`\n"
        f"Zone: {'ON' if config.get('zone_enabled') else 'OFF'}\n"
        f"CPU/RAM: {psutil.cpu_percent(interval=0.1):.1f}% / {psutil.virtual_memory().percent:.1f}%\n"
        f"Disk: {disk.percent:.1f}%\n"
        f"Dosya sayısı: {files}\n"
        f"Data: `{DATA_DIR}`"
    )

def status_text(camera: CameraManager) -> str:
    return (
        "📊 *Durum*\n\n"
        f"Alarm: {'AKTİF' if config.get('armed') else 'PASİF'}\n"
        f"Mod: `{config.get('mode')}`\n"
        f"Algılama: `{config.get('detect_mode')}`\n"
        f"Hassasiyet: `{config.get('sensitivity')}`\n"
        f"Kamera: {'ONLINE' if camera.online else 'OFFLINE'}\n"
        f"Zone: {'ON' if config.get('zone_enabled') else 'OFF'}\n"
        f"Ses alarmı: {'ON' if config.get('sound_alarm_enabled') else 'OFF'} | eşik `{config.get('sound_threshold')}` | son seviye `{getattr(globals().get('app_audio_ref', None), 'last_level', 0.0):.4f}`"
    )

# =============================================================================
# TELEGRAM APP
# =============================================================================

config = RuntimeConfig()

KEYBOARD = ReplyKeyboardMarkup(
    [
        ["🚀 Başlat", "🛑 Durdur"],
        ["📸 Foto", "🎥 Video", "🎙️ Ses"],
        ["📊 Durum", "🩺 Health"],
        ["🧠 İnsan", "🔀 Hibrit", "🏃 Hareket"],
        ["🌙 Gece", "🏠 Ev", "🚪 Dışarı", "🔕 Sessiz"],
        ["📅 Günlük", "🗂️ Kayıtlar", "🧹 Temizle"],
    ], resize_keyboard=True
)

HELP = """🛡️ *Telegram Security Sentinel*

Yeni farklar:
• YOLO varsa insan algılama, yoksa HOG fallback
• Sadece insan / hibrit / hareket modları
• Alarm modları: home, away, night, silent
• Zone izleme
• Kutulu/etiketli alarm fotoğrafı
• Günlük özet
• Kamera donma/kopma health check
• Ses algılama: görüntü dışında ses alırsa 35 sn WAV kayıt
• Anti-spam olay cooldown

Komutlar:
/start /status /health /arm /disarm /photo /video /audio /records /daily /cleanup
/audio 35 /audio_level /audio_devices
/sound_alarm on|off
/sound_sensitivity low|normal|high
/mode home|away|night|silent
/sensitivity low|normal|high
/detect person|hybrid|motion
/zone on|off
"""

class TelegramSecurityApp:
    def __init__(self):
        self.camera = CameraManager(CAMERA_INDEX)
        self.motion = MotionDetector(config)
        self.person = PersonDetector()
        self.audio = AudioManager(config)
        global app_audio_ref
        app_audio_ref = self.audio
        self.stop_event = threading.Event()
        self.last_alert_at = 0.0
        self.last_camera_warning = 0.0
        self.application = Application.builder().token(TELEGRAM_TOKEN).build()
        self.register()

    def is_auth(self, update: Update) -> bool:
        return bool(update.effective_chat) and str(update.effective_chat.id) == str(ALLOWED_CHAT_ID)

    async def guard(self, update: Update) -> bool:
        if self.is_auth(update):
            return True
        if update.message:
            await update.message.reply_text("⛔ Yetkisiz chat.")
        return False

    def register(self):
        a = self.application
        for name, fn in [
            ("start", self.start), ("help", self.help), ("status", self.status), ("health", self.health),
            ("arm", self.arm), ("disarm", self.disarm), ("photo", self.photo), ("video", self.video), ("audio", self.audio_cmd),
            ("audio_level", self.audio_level), ("audio_devices", self.audio_devices),
            ("records", self.records), ("daily", self.daily), ("cleanup", self.cleanup),
            ("mode", self.mode), ("sensitivity", self.sensitivity), ("detect", self.detect), ("zone", self.zone),
            ("sound_alarm", self.sound_alarm), ("sound_sensitivity", self.sound_sensitivity),
        ]:
            a.add_handler(CommandHandler(name, fn))
        a.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, self.buttons))

    async def start(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        await update.message.reply_text("🛡️ Telegram Security Sentinel hazır. Bu sürüm insan algılama, akıllı modlar ve ses alarmı içerir.", reply_markup=KEYBOARD)

    async def help(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        await update.message.reply_text(HELP, parse_mode=ParseMode.MARKDOWN, reply_markup=KEYBOARD)

    async def status(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        await update.message.reply_text(status_text(self.camera), parse_mode=ParseMode.MARKDOWN)

    async def health(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        await update.message.reply_text(health_text(self.camera, self.person), parse_mode=ParseMode.MARKDOWN)

    async def arm(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        if self.camera.open():
            config.set("armed", True)
            add_event("system", "Alarm açıldı")
            await update.message.reply_text("🚀 Alarm aktif. Akıllı izleme başladı.", reply_markup=KEYBOARD)
        else:
            await update.message.reply_text("❌ Kamera açılamadı. Windows kamera izinlerini ve kamera indexini kontrol et.")

    async def disarm(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        config.set("armed", False)
        add_event("system", "Alarm kapatıldı")
        await update.message.reply_text("🛑 Alarm kapatıldı.", reply_markup=KEYBOARD)

    async def mode(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        if not context.args or context.args[0] not in MODE_PROFILES:
            await update.message.reply_text("Kullanım: /mode home|away|night|silent")
            return
        m = context.args[0]
        config.set("mode", m)
        config.update(MODE_PROFILES[m])
        add_event("config", f"Mod değişti: {m}")
        await update.message.reply_text(f"✅ Mod: {m}")

    async def sensitivity(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        if not context.args or context.args[0] not in SENSITIVITY_PROFILES:
            await update.message.reply_text("Kullanım: /sensitivity low|normal|high")
            return
        s = context.args[0]
        config.set("sensitivity", s)
        config.update(SENSITIVITY_PROFILES[s])
        await update.message.reply_text(f"✅ Hassasiyet: {s}")

    async def detect(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        if not context.args or context.args[0] not in ["person", "hybrid", "motion"]:
            await update.message.reply_text("Kullanım: /detect person|hybrid|motion")
            return
        config.set("detect_mode", context.args[0])
        await update.message.reply_text(f"✅ Algılama modu: {context.args[0]}")

    async def zone(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        if not context.args or context.args[0] not in ["on", "off"]:
            await update.message.reply_text("Kullanım: /zone on|off")
            return
        config.set("zone_enabled", context.args[0] == "on")
        await update.message.reply_text(f"✅ Zone: {context.args[0].upper()} Varsayılan alan: {config.get('zone')}")

    async def photo(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        path = await asyncio.to_thread(self.take_annotated_photo)
        if not path:
            await update.message.reply_text("❌ Foto alınamadı.")
            return
        add_event("manual_photo", "Manuel anotasyonlu foto", snapshot_path=path)
        with path.open("rb") as f:
            await update.message.reply_photo(photo=f, caption="📸 Akıllı foto")

    def take_annotated_photo(self) -> Optional[Path]:
        if not self.camera.online and not self.camera.open(): return None
        frame = self.camera.read()
        if frame is None: return None
        pd = self.person.detect(frame, float(config.get("person_confidence")))
        ann = annotate_frame(frame, config, pd, f"{APP_NAME} | {datetime.now().strftime('%H:%M:%S')}")
        return save_snapshot(ann, "manual_smart")

    async def video(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        sec = int(config.get("manual_video_seconds"))
        await update.message.reply_text(f"🎥 {sec} sn video hazırlanıyor...")
        path = await asyncio.to_thread(record_clip, self.camera, sec, "manual")
        if not path:
            await update.message.reply_text("❌ Video alınamadı.")
            return
        add_event("manual_video", "Manuel video", video_path=path)
        with path.open("rb") as f:
            await update.message.reply_video(video=f, caption="🎥 Manuel video", supports_streaming=True)

    async def audio_cmd(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        if sd is None:
            await update.message.reply_text("❌ Mikrofon modülü yok. Kurulum: pip install sounddevice")
            return
        try:
            sec = int(context.args[0]) if context.args else int(config.get("manual_audio_seconds"))
        except Exception:
            sec = int(config.get("manual_audio_seconds"))
        sec = max(31, min(sec, 300))
        await update.message.reply_text(f"🎙️ {sec} sn ses kaydı alınıyor...")
        path = await asyncio.to_thread(self.audio.record_wav, sec, "manual_audio")
        if not path:
            await update.message.reply_text("❌ Ses kaydı alınamadı. Mikrofon izni/cihazı kontrol et.")
            return
        add_event("manual_audio", f"Manuel ses kaydı {sec} sn", audio_path=path)
        with path.open("rb") as f:
            await update.message.reply_document(document=f, filename=path.name, caption=f"🎙️ Manuel ses kaydı ({sec} sn)")

    async def audio_level(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        level = await asyncio.to_thread(self.audio.measure_level, 1.0)
        await update.message.reply_text(f"🎚️ Anlık ses seviyesi: {level:.4f}\nEşik: {float(config.get('sound_threshold')):.4f}")

    async def audio_devices(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        await update.message.reply_text(self.audio.list_devices_text())

    async def sound_alarm(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        if not context.args or context.args[0] not in ["on", "off"]:
            await update.message.reply_text("Kullanım: /sound_alarm on|off")
            return
        enabled = context.args[0] == "on"
        config.set("sound_alarm_enabled", enabled)
        add_event("config", f"Ses alarmı: {'on' if enabled else 'off'}")
        await update.message.reply_text(f"✅ Ses alarmı: {'ON' if enabled else 'OFF'}")

    async def sound_sensitivity(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        if not context.args or context.args[0] not in SOUND_SENSITIVITY_PROFILES:
            await update.message.reply_text("Kullanım: /sound_sensitivity low|normal|high")
            return
        level = context.args[0]
        config.set("sound_threshold", SOUND_SENSITIVITY_PROFILES[level])
        await update.message.reply_text(f"✅ Ses hassasiyeti: {level} | eşik {SOUND_SENSITIVITY_PROFILES[level]:.3f}")

    async def records(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        await update.message.reply_text("🗂️ Son olaylar:\n" + latest_events(12))

    async def daily(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        await update.message.reply_text(daily_summary(), parse_mode=ParseMode.MARKDOWN)

    async def cleanup(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await self.guard(update): return
        d, mb = await asyncio.to_thread(cleanup_files)
        add_event("cleanup", f"{d} dosya temizlendi")
        await update.message.reply_text(f"🧹 Temizlik tamamlandı. Silinen: {d}, boşalan: {mb:.2f} MB")

    async def buttons(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        txt = update.message.text if update.message else ""
        mapping = {
            "🚀 Başlat": self.arm, "🛑 Durdur": self.disarm, "📸 Foto": self.photo, "🎥 Video": self.video, "🎙️ Ses": self.audio_cmd,
            "📊 Durum": self.status, "🩺 Health": self.health, "📅 Günlük": self.daily, "🗂️ Kayıtlar": self.records,
            "🧹 Temizle": self.cleanup,
        }
        if txt == "🧠 İnsan":
            context.args = ["person"]; await self.detect(update, context); return
        if txt == "🔀 Hibrit":
            context.args = ["hybrid"]; await self.detect(update, context); return
        if txt == "🏃 Hareket":
            context.args = ["motion"]; await self.detect(update, context); return
        if txt == "🌙 Gece":
            context.args = ["night"]; await self.mode(update, context); return
        if txt == "🏠 Ev":
            context.args = ["home"]; await self.mode(update, context); return
        if txt == "🚪 Dışarı":
            context.args = ["away"]; await self.mode(update, context); return
        if txt == "🔕 Sessiz":
            context.args = ["silent"]; await self.mode(update, context); return
        await mapping.get(txt, self.help)(update, context)

    def telegram_api(self, method: str) -> str:
        return f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/{method}"

    def send_alert_sync(self, event_id: int, kind: str, score: float, conf: float, snapshot: Path, video: Optional[Path]):
        if config.get("mode") == "silent":
            # Sessiz modda sadece kayıt al, Telegram spam yok.
            return
        msg = (
            f"🚨 {kind}\n\n"
            f"Kamera: {CAMERA_NAME}\n"
            f"Olay ID: {event_id}\n"
            f"Mod: {config.get('mode')} / {config.get('detect_mode')}\n"
            f"Hareket skoru: %{score:.0f}\n"
            f"İnsan güveni: %{conf*100:.0f}"
        )
        requests.post(self.telegram_api("sendMessage"), data={"chat_id": ALLOWED_CHAT_ID, "text": msg}, timeout=15)
        if config.get("send_photo_on_alert") and snapshot.exists():
            with snapshot.open("rb") as f:
                requests.post(self.telegram_api("sendPhoto"), data={"chat_id": ALLOWED_CHAT_ID, "caption": "📸 Anotasyonlu alarm fotoğrafı"}, files={"photo": f}, timeout=30)
        if config.get("send_video_on_alert") and video and video.exists() and video.stat().st_size <= 50 * 1024 * 1024:
            with video.open("rb") as f:
                requests.post(self.telegram_api("sendVideo"), data={"chat_id": ALLOWED_CHAT_ID, "caption": "🎥 Alarm videosu", "supports_streaming": "true"}, files={"video": f}, timeout=90)

    def send_sound_alert_sync(self, event_id: int, level: float, audio: Path):
        if config.get("mode") == "silent":
            return
        msg = (
            f"🔊 Ses Alarmı\n\n"
            f"Kamera: {CAMERA_NAME}\n"
            f"Olay ID: {event_id}\n"
            f"Ses seviyesi: {level:.4f}\n"
            f"Kayıt: {int(config.get('sound_record_seconds'))} sn"
        )
        requests.post(self.telegram_api("sendMessage"), data={"chat_id": ALLOWED_CHAT_ID, "text": msg}, timeout=15)
        if audio.exists() and audio.stat().st_size <= 50 * 1024 * 1024:
            with audio.open("rb") as f:
                requests.post(self.telegram_api("sendDocument"), data={"chat_id": ALLOWED_CHAT_ID, "caption": "🎙️ Ses alarmı kaydı"}, files={"document": f}, timeout=120)

    def audio_loop(self):
        logger.info("Ses izleme başladı")
        while not self.stop_event.is_set():
            try:
                if not config.get("armed") or not config.get("sound_alarm_enabled"):
                    time.sleep(1); continue
                trigger, level, duration = self.audio.detect_sound()
                now = time.monotonic()
                if trigger and now - self.audio.last_alert_at >= float(config.get("sound_cooldown")):
                    self.audio.last_alert_at = now
                    sec = max(31, int(config.get("sound_record_seconds")))
                    logger.warning("Ses alarmı: level=%.4f duration=%.1f sec=%s", level, duration, sec)
                    audio_path = self.audio.record_wav(sec, "sound_alert")
                    if audio_path:
                        event_id = add_event("sound", f"Ses algılandı level={level:.4f}", audio_path=audio_path, motion_score=min(100.0, level*1000), detect_mode="sound", sent=True)
                        self.send_sound_alert_sync(event_id, level, audio_path)
                time.sleep(0.15)
            except Exception:
                logger.exception("Ses izleme hatası")
                time.sleep(3)

    def monitor_loop(self):
        logger.info("Monitor başladı")
        while not self.stop_event.is_set():
            try:
                if not config.get("armed"):
                    time.sleep(1); continue
                if not self.camera.online and not self.camera.open():
                    if time.monotonic() - self.last_camera_warning > 120:
                        add_event("camera", "Kamera offline")
                        self.last_camera_warning = time.monotonic()
                    time.sleep(5); continue
                frame = self.camera.read()
                if self.camera.frozen():
                    logger.warning("Kamera donmuş olabilir; reconnect deneniyor")
                    self.camera.reconnect()
                    add_event("camera", "Kamera donma şüphesi, reconnect denendi")
                    continue
                motion = self.motion.detect(frame)
                pd = self.person.detect(frame, float(config.get("person_confidence"))) if frame is not None else PersonDetection(False, 0, [], self.person.engine)
                detect_mode = config.get("detect_mode")
                trigger = False
                kind = ""
                if detect_mode == "person":
                    trigger = pd.found
                    kind = "İnsan Algılandı"
                elif detect_mode == "motion":
                    trigger = motion.detected and motion.duration >= MOTION_PHOTO_DELAY_SECONDS
                    kind = "Hareket Algılandı"
                else:
                    trigger = pd.found or (motion.detected and motion.duration >= MOTION_PHOTO_DELAY_SECONDS and motion.score >= 50)
                    kind = "İnsan Algılandı" if pd.found else "Hibrit Hareket Alarmı"
                now = time.monotonic()
                if trigger and frame is not None and now - self.last_alert_at >= float(config.get("motion_cooldown")):
                    self.last_alert_at = now
                    annotated = annotate_frame(frame, config, pd, kind)
                    snap = save_snapshot(annotated, "alert")
                    vid = record_clip(self.camera, int(config.get("motion_video_seconds")), "alert") if config.get("send_video_on_alert") else None
                    etype = "person" if pd.found else ("hybrid" if detect_mode == "hybrid" else "motion")
                    event_id = add_event(etype, kind, snapshot_path=snap, video_path=vid or "", motion_score=motion.score, person_confidence=pd.confidence, detect_mode=detect_mode, sent=True)
                    logger.warning("Alarm event=%s kind=%s motion=%.1f person=%.2f", event_id, kind, motion.score, pd.confidence)
                    self.send_alert_sync(event_id, kind, motion.score, pd.confidence, snap, vid)
                time.sleep(max(0.04, 1 / FPS))
            except Exception:
                logger.exception("Monitor hatası")
                time.sleep(3)

    async def post_init(self, app: Application):
        await app.bot.delete_webhook(drop_pending_updates=True)
        await app.bot.send_message(chat_id=ALLOWED_CHAT_ID, text="✅ Telegram Security Sentinel çalıştı. /start yaz.")

    def run(self):
        init_db()
        add_event("system", "Program başladı")
        threading.Thread(target=self.monitor_loop, daemon=True, name="monitor").start()
        threading.Thread(target=self.audio_loop, daemon=True, name="audio-monitor").start()
        self.application.post_init = self.post_init
        self.application.run_polling(allowed_updates=Update.ALL_TYPES)

def main():
    print(f"{APP_NAME} başlatılıyor")
    print(f"Data: {DATA_DIR}")
    print("Telegram'da /start yaz.")
    app = TelegramSecurityApp()
    app.run()

if __name__ == "__main__":
    if not TELEGRAM_TOKEN or not ALLOWED_CHAT_ID:
        print("HATA: TELEGRAM_TOKEN ve ALLOWED_CHAT_ID .env içinde ayarlanmalı.")
        print("Örnek: copy .env.example .env")
        raise SystemExit(2)
    main()
