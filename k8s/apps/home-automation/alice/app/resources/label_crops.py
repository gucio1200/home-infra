import datetime
import json
import os
import sqlite3
import time
import urllib.parse
import urllib.request
from pathlib import Path

import cv2
import numpy
from ultralytics import YOLO

FRIGATE_URL = os.environ["FRIGATE_URL"]
CLIPS = Path(os.environ["CLIPS_DIR"])
DATASET = Path(os.environ["DATASET_DIR"])
DATABASE = os.environ["DATABASE"]
MODELS = os.environ["MODELS"].split(",")
FIRST_DAY = os.environ["FIRST_DAY"]
RUN_SECONDS = float(os.environ["RUN_SECONDS"])
CLASSES = {"person": 0, "bicycle": 1, "car": 2, "motorcycle": 3, "cat": 15, "dog": 16}
ANIMALS = {CLASSES["cat"], CLASSES["dog"]}
COLOUR_NOISE = 12
CONFIDENCE = 0.3
SAME_PLACE = 0.5
SLOT_SECONDS = 1800
LOOK_BACK_SECONDS = 3600


def get_events(after):
    window = {"after": after, "has_snapshot": 1, "in_progress": 0, "sort": "date_asc", "limit": 1000}
    with urllib.request.urlopen(f"{FRIGATE_URL}/api/events?{urllib.parse.urlencode(window)}", timeout=60) as response:
        return json.load(response)


def clip_path(event):
    return CLIPS / f"{event['camera']}-{event['id']}-clean.webp"


def overlap(a, b):
    width = max(0, min(a[2], b[2]) - max(a[0], b[0]))
    height = max(0, min(a[3], b[3]) - max(a[1], b[1]))
    shared = width * height
    return shared / ((a[2] - a[0]) * (a[3] - a[1]) + (b[2] - b[0]) * (b[3] - b[1]) - shared)


def contains(objects, wanted):
    return any(kind == wanted[0] and overlap(box, wanted[1]) >= SAME_PLACE for kind, box in objects)


def event_object(event):
    left, top, width, height = event["data"]["region"]
    x, y, w, h = event["data"]["box"]
    box = [(x - left) / width, (y - top) / height, (x + w - left) / width, (y + h - top) / height]
    return CLASSES[event["label"]], box


def detect(model, picture):
    size = picture.shape[0]
    found = model.predict(picture, imgsz=size, conf=CONFIDENCE, iou=0.6, classes=list(CLASSES.values()), verbose=False)
    return [(int(kind), box) for kind, box in zip(found[0].boxes.cls, found[0].boxes.xyxyn.tolist())]


def is_night_animal(picture, objects):
    infrared = numpy.ptp(picture, axis=2).max() < COLOUR_NOISE
    return infrared and any(kind in ANIMALS for kind, _ in objects)


def same_objects(first, second):
    everything_found = all(contains(second, item) for item in first)
    return len(first) == len(second) and everything_found and all(contains(first, item) for item in second)


def agreed_objects(models, event, picture):
    own, *judges = models
    objects = detect(own, picture)
    if not contains(objects, event_object(event)) or is_night_animal(picture, objects):
        return []
    for judge in judges:
        seen = detect(judge, picture)
        if not same_objects(objects, seen):
            return []
        objects = seen
    return objects


def save(event, picture, objects):
    rows = [
        f"{kind} {(left + right) / 2:.6f} {(top + bottom) / 2:.6f} {right - left:.6f} {bottom - top:.6f}\n"
        for kind, (left, top, right, bottom) in objects
    ]
    (DATASET / "labels" / "train" / f"{event['id']}.txt").write_text("".join(rows))
    image = DATASET / "images" / "train" / f"{event['id']}.jpg"
    cv2.imwrite(str(image), picture, [cv2.IMWRITE_JPEG_QUALITY, 95])


def main():
    deadline = time.monotonic() + RUN_SECONDS
    database = sqlite3.connect(DATABASE, isolation_level=None)
    database.execute("CREATE TABLE IF NOT EXISTS checked (id PRIMARY KEY, start_time, slot, added)")
    newest = database.execute("SELECT max(start_time) FROM checked").fetchone()[0] or 0
    after = max(datetime.datetime.fromisoformat(FIRST_DAY).timestamp(), newest - LOOK_BACK_SECONDS)
    recent = "SELECT id, slot, added FROM checked WHERE start_time > ?"
    rows = database.execute(recent, (after - SLOT_SECONDS,)).fetchall()
    checked = {row[0] for row in rows}
    full = {row[1] for row in rows if row[2]}
    present = {path.stem for path in DATASET.parent.glob("*/images/*/*")}
    events = [
        event
        for event in get_events(after)
        if event["id"] not in checked and event["label"] in CLASSES and clip_path(event).exists()
    ]
    models = [YOLO(path) for path in MODELS] if events else []
    done = added = 0
    for event in events:
        if time.monotonic() > deadline:
            break
        slot = f"{event['camera']} {event['label']} {int(event['start_time'] // SLOT_SECONDS)}"
        objects = []
        if slot not in full and present.isdisjoint((event["id"], f"{event['camera']}-{event['id']}")):
            picture = cv2.imread(str(clip_path(event)))
            objects = [] if picture is None else agreed_objects(models, event, picture)
        if objects:
            save(event, picture, objects)
            full.add(slot)
        row = (event["id"], event["start_time"], slot, int(bool(objects)))
        database.execute("INSERT INTO checked VALUES (?, ?, ?, ?)", row)
        done += 1
        added += bool(objects)
    print(f"checked {done} of {len(events)}, added {added}")


if __name__ == "__main__":
    main()
