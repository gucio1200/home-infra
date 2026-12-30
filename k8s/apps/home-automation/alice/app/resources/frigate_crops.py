import json
import os
import shutil
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request

import cv2
import numpy

FRIGATE_URL = os.environ["FRIGATE_URL"]
OUTPUT_DIR = os.environ["OUTPUT_DIR"]
KEEP_SECONDS = float(os.environ["KEEP_DAYS"]) * 86400
RUN_SECONDS = float(os.environ["RUN_SECONDS"])
PAUSE_SECONDS = 0.1
PAGE = 1000
CLIPS = os.path.join(OUTPUT_DIR, "clips")
DATABASE = os.path.join(OUTPUT_DIR, "frigate.db")
PARTIAL_CLIP = os.path.join(OUTPUT_DIR, "partial.webp")
PARTIAL_DATABASE = os.path.join(OUTPUT_DIR, "partial.db")


def get(path, **params):
    query = urllib.parse.urlencode(params)
    with urllib.request.urlopen(f"{FRIGATE_URL}/api/{path}?{query}", timeout=30) as response:
        return response.read()


def get_snapshot(event_id):
    try:
        raw = get(f"events/{event_id}/snapshot-clean.webp")
    except urllib.error.HTTPError as error:
        if error.code in (502, 503, 504):
            raise
        return None
    return cv2.imdecode(numpy.frombuffer(raw, numpy.uint8), cv2.IMREAD_COLOR) if raw else None


def crop(image, region, size):
    height, width = image.shape[:2]
    x, y, side = round(region[0] * width), round(region[1] * height), round(region[2] * width)
    part = image[y : y + side, x : x + side]
    square = numpy.zeros((side, side, 3), numpy.uint8)
    square[: part.shape[0], : part.shape[1]] = part
    return cv2.resize(square, size, interpolation=cv2.INTER_LINEAR)


def clip_path(camera, event_id):
    return os.path.join(CLIPS, f"{camera}-{event_id}-clean.webp")


def save_clip(event, size):
    data = event["data"] or {}
    image = get_snapshot(event["id"]) if data.get("region") else None
    if image is None:
        return False
    lossless = [cv2.IMWRITE_WEBP_QUALITY, 101]
    cv2.imwrite(PARTIAL_CLIP, crop(image, data["region"], size), lossless)
    taken = data.get("snapshot_frame_time") or event["start_time"]
    os.utime(PARTIAL_CLIP, (taken, taken))
    os.replace(PARTIAL_CLIP, clip_path(event["camera"], event["id"]))
    return True


def expire(database, oldest):
    expired = database.execute("SELECT camera, id FROM event WHERE start_time < ?", (oldest,)).fetchall()
    for camera, event_id in expired:
        if os.path.exists(clip_path(camera, event_id)):
            os.remove(clip_path(camera, event_id))
    database.execute("DELETE FROM event WHERE start_time < ?", (oldest,))
    return len(expired)


def fetch(database, size, oldest, deadline):
    covered_since = database.execute("PRAGMA user_version").fetchone()[0]
    caught_up = 0 < covered_since <= oldest
    database.execute("PRAGMA user_version = 0")
    known = {row[0] for row in database.execute("SELECT id FROM event")}
    before, added = time.time(), 0
    while True:
        window = {"after": oldest, "before": before, "limit": PAGE}
        page = json.loads(get("events", has_snapshot=1, in_progress=0, **window))
        fresh = [event for event in page if event["id"] not in known]
        for event in fresh:
            if time.monotonic() > deadline:
                return added, False
            saved = save_clip(event, size)
            row = (event["id"], event["camera"], int(saved), event["start_time"])
            database.execute("INSERT INTO event VALUES (?, ?, ?, ?)", row)
            added += saved
            time.sleep(PAUSE_SECONDS)
        if len(page) < PAGE or (caught_up and not fresh):
            database.execute(f"PRAGMA user_version = {int(oldest)}")
            return added, True
        before = page[-1]["start_time"]


def main():
    deadline = time.monotonic() + RUN_SECONDS
    oldest = time.time() - KEEP_SECONDS
    os.makedirs(CLIPS, exist_ok=True)
    model = json.loads(get("config"))["model"]
    if os.path.exists(DATABASE):
        shutil.copyfile(DATABASE, PARTIAL_DATABASE)
    database = sqlite3.connect(PARTIAL_DATABASE, isolation_level=None)
    database.execute("PRAGMA journal_mode = OFF")
    database.execute("CREATE TABLE IF NOT EXISTS event (id PRIMARY KEY, camera, has_snapshot, start_time)")
    try:
        removed = expire(database, oldest)
        added, complete = fetch(database, (model["width"], model["height"]), oldest, deadline)
        total = database.execute("SELECT sum(has_snapshot) FROM event").fetchone()[0]
        print(f"added {added}, removed {removed}, total {total}, complete {complete}")
    finally:
        database.close()
        os.replace(PARTIAL_DATABASE, DATABASE)


if __name__ == "__main__":
    main()
