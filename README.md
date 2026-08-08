# Telegram Security Sentinel

Telegram-controlled camera and microphone security agent for Windows/Linux.

It monitors a webcam for motion/person events and monitors the microphone for loud sounds. Alerts are sent to an authorized Telegram chat with photos, video clips, and 35+ second audio recordings.

## Features

- Telegram-only control, no web panel required
- Authorized chat ID protection
- Camera snapshot and MP4 recording
- Motion detection with OpenCV
- Person detection with YOLO when installed, OpenCV HOG fallback
- Sound detection: records 35 seconds or longer when audio is detected
- Manual `/audio 35` recording command
- Modes: `home`, `away`, `night`, `silent`
- Sensitivity controls for motion and sound
- SQLite event log
- Retention cleanup
- Health and daily summary commands

## Safety note

This project is for your own devices and spaces where you have permission to monitor. It does not include stealth, persistence, evasion, or hidden recording features. Configure it transparently and follow local laws.

## Install

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

Optional better person detection:

```powershell
pip install -r requirements-yolo.txt
```

Linux may need PortAudio:

```bash
sudo apt-get install libportaudio2
```

## Configure

Copy `.env.example` to `.env`:

```powershell
copy .env.example .env
```

Edit `.env`:

```env
TELEGRAM_TOKEN=your_botfather_token
ALLOWED_CHAT_ID=your_telegram_chat_id
```

## Run

```powershell
python guvenlik.py
```

Then send `/start` to the bot.

## Telegram commands

```text
/start /help
/status /health
/arm /disarm
/photo
/video
/audio 35
/audio_level
/audio_devices
/sound_alarm on|off
/sound_sensitivity low|normal|high
/mode home|away|night|silent
/sensitivity low|normal|high
/detect person|hybrid|motion
/zone on|off
/records
/daily
/cleanup
```

## Default sound behavior

When armed, if sound exceeds the threshold for a short sustained period, the agent records a WAV file for at least 35 seconds and sends it to Telegram. In `silent` mode it records but does not send Telegram alerts.

## Screenshots

> Demo screenshots use illustrative sample data only; no real Telegram token, private chat, camera image, or home audio is included.

### Telegram dashboard

![Telegram dashboard](screenshots/telegram-dashboard.svg)

### Sound alert recording

![Sound alert](screenshots/sound-alert.svg)

### Architecture

![Architecture](screenshots/architecture.svg)

## Project structure

```text
guvenlik.py          # single-file app
requirements.txt
requirements-yolo.txt
.env.example
README.md
LICENSE
```

## Roadmap

- Simple GUI-free config wizard
- Multi-camera profiles
- Audio event spectrogram preview
- Docker/Linux service template
- Packaged Windows executable
