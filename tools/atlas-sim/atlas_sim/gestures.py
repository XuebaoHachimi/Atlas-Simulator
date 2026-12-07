"""Pixel/percentage gestures and verified host input receipts."""
import math
import time

from . import AtlasError, Deadline


def point(client, x, y, pct=False):
    width, height = client.geometry
    if any(type(value) not in (int, float) or not math.isfinite(value) for value in (x, y)):
        raise AtlasError("invalid_coordinate", "Coordinates must be finite numbers", exit_code=2)
    if pct:
        if not (0 <= x <= 100 and 0 <= y <= 100):
            raise AtlasError("invalid_coordinate", "Percentage coordinates are in 0–100", exit_code=2)
        return round(x * (width - 1) / 100), round(y * (height - 1) / 100)
    if not (x == int(x) and y == int(y) and 0 <= x < width and 0 <= y < height):
        raise AtlasError("invalid_coordinate", f"Coordinates must be pixels inside {width}×{height}", exit_code=2)
    return int(x), int(y)


def event(xy, when, down):
    return {"x": xy[0], "y": xy[1], "timestampMs": when, "down": down}


def _single(client, xy, down, timeout=None):
    result = client.request("input", {"x": xy[0], "y": xy[1], "down": down}, timeout=timeout)
    if result.get("accepted") is not True:
        raise AtlasError("input_unconfirmed", "Runtime did not accept the contact event", receipt=result)
    return result


def _batch(client, generation, events, timeout):
    sequence = time.monotonic_ns() // 1000
    batch = {"kind": "touch", "generation": generation, "sequence": sequence, "events": events}
    receipt = client.request("input", {"batch": batch}, timeout=timeout)
    if (receipt.get("completed") is not True or receipt.get("releaseAccepted") is not True
            or receipt.get("generation") != generation or receipt.get("sequence") != sequence):
        raise AtlasError("input_unconfirmed", "Runtime did not confirm the entire touch batch and release", receipt=receipt)
    return receipt


def _generation(client, timeout=None):
    status = client.request("status", timeout=timeout)
    generation = status.get("generation")
    if type(generation) is not int or status.get("hostProcessRunning") is not True:
        raise AtlasError("input_unavailable", "Touch requires a running session with generation support")
    return generation


def _duration(ms):
    if type(ms) is not int or not 1 <= ms <= 60000:
        raise AtlasError("invalid_duration", "Gesture duration must be 1–60000 ms", exit_code=2)


def long_press(client, x, y, *, ms=600, pct=False, timeout=None):
    _duration(ms)
    xy = point(client, x, y, pct)
    deadline = Deadline(timeout) if timeout is not None else None
    generation = _generation(client, deadline.check() if deadline else None)
    if ms <= 1500:
        return _batch(client, generation, [event(xy, 0, True), event(xy, ms, False)],
                      deadline.check() if deadline else None)
    try:
        press = _single(client, xy, True)
        if deadline:
            deadline.pause(ms / 1000)
            deadline.check()
        else:
            time.sleep(ms / 1000)
    finally:
        if _generation(client) != generation:
            raise AtlasError("stale_generation", "Original gesture session stopped or changed before release")
        release = _single(client, xy, False)
    return {"completed": True, "releaseAccepted": True, "generation": generation,
            "press": press, "release": release}


def tap(client, x, y, *, pct=False, timeout=None, expected_generation=None):
    if expected_generation is None:
        return long_press(client, x, y, pct=pct, ms=55, timeout=timeout)
    xy = point(client, x, y, pct)
    deadline = Deadline(timeout) if timeout is not None else None
    if _generation(client, deadline.check() if deadline else None) != expected_generation:
        raise AtlasError("stale_generation", "Pairing confirmation belongs to a different core start")
    # Runtime checks the batch generation again before sending either contact.
    return _batch(client, expected_generation, [event(xy, 0, True), event(xy, 55, False)],
                  deadline.check() if deadline else None)


def swipe(client, x1, y1, x2, y2, *, ms=350, pct=False, hold_ms=0, timeout=None):
    _duration(ms)
    if type(hold_ms) is not int or not 0 <= hold_ms <= 1400:
        raise AtlasError("invalid_duration", "Drag hold time must be 0–1400 ms", exit_code=2)
    start, end = point(client, x1, y1, pct), point(client, x2, y2, pct)
    deadline = Deadline(timeout) if timeout is not None else None
    generation = _generation(client, deadline.check() if deadline else None)
    def coordinate(fraction):
        return tuple(round(a + (b - a) * fraction) for a, b in zip(start, end))

    count = max(1, math.ceil(ms / 40))
    if hold_ms + ms <= 1500:
        count = min(30, count)
        events = [event(start, 0, True)]
        events.extend(event(coordinate(i / count), hold_ms + round(ms * i / count), True)
                      for i in range(1, count + 1))
        events.append(event(end, hold_ms + ms, False))
        receipt = _batch(client, generation, events, deadline.check() if deadline else None)
        return {"completed": True, "releaseAccepted": True, "batches": [receipt]}
    # Consecutive down=True samples are moves of the same held contact in
    # Runtime. Ending an intermediate batch would synthesize a new touch.
    started = time.monotonic()
    current = start
    try:
        _single(client, current, True, deadline.check() if deadline else None)
        for i in range(1, count + 1):
            due = started + (hold_ms + ms * i / count) / 1000
            delay = max(0, due - time.monotonic())
            if deadline:
                deadline.pause(delay)
            else:
                time.sleep(delay)
            timeout = deadline.check() if deadline else None
            if _generation(client, timeout) != generation:
                raise AtlasError("stale_generation", "Original gesture session changed during drag")
            current = coordinate(i / count)
            _single(client, current, True, deadline.check() if deadline else None)
    finally:
        if _generation(client) == generation:
            release = _single(client, current, False)
        else:
            raise AtlasError("stale_generation", "Original gesture session changed before release")
    return {"completed": True, "releaseAccepted": True, "generation": generation,
            "moves": count, "release": release}


def drag(client, x1, y1, x2, y2, *, ms=550, pct=False, hold_ms=250):
    return swipe(client, x1, y1, x2, y2, ms=ms, pct=pct, hold_ms=hold_ms)


def button(client, name, *, clicks=1):
    result = client.request("device-button", {"button": name, "clicks": clicks})
    if result.get("accepted") is not True:
        raise AtlasError("input_unconfirmed", "Runtime did not confirm the device button", receipt=result)
    return result
