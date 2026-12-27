"""Exercise the actual Windows CLIs with strictly test-owned source, destination and queue."""
import argparse
import copy
import ctypes
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import time
import zipfile

parser = argparse.ArgumentParser()
for name in ("root", "inspector", "outbox"):
    parser.add_argument("--" + name, required=True, type=Path)
args = parser.parse_args()
def ordinary(path):
    return str(path).removeprefix("\\\\?\\")


def io_path(path):
    return Path("\\\\?\\" + ordinary(path))


root = args.root
if os.name != "nt" or not root.is_absolute() or not root.parent.is_dir():
    raise ValueError("existing local parent and fresh Windows fixture root required")
root = io_path(root)
root.mkdir()
files, out, queue = [root / s for s in ("source", "output", "queue")]
for folder in (files, out, queue):
    folder.mkdir()
cases = []


def check(name, condition):
    if not condition:
        raise AssertionError(name)
    cases.append(name)
    print("PASS", name, flush=True)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    # Independent producer-side encoding for the known fixture alphabet.
    raw = json.dumps(obj, ensure_ascii=True, separators=(",", ":"))
    return re.sub(r"\\u[0-9a-f]{4}", lambda m: "\\u" + m[0][2:].upper(), raw).encode()


def call(exe, *argv, ok=True):
    command = [ordinary(exe), *map(ordinary, argv)]
    start = time.monotonic()
    r = subprocess.run(command, capture_output=True, timeout=50, encoding="utf-8", errors="strict")
    with (root / "calls.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps(dict(argv=command, exit=r.returncode, stdout=r.stdout, stderr=r.stderr,
                                  elapsed_ms=round((time.monotonic() - start) * 1000))) + "\n")
    if ok != (r.returncode == 0):
        raise RuntimeError(f"{argv[0]} exit {r.returncode}: {r.stderr[:400]} {r.stdout[:180]}")
    return json.loads(r.stdout or r.stderr)


cap = 65536
identity = dict(OriginRepo="Nobodyworld/sys-artifact-handoff", RunId="disk-1",
                ContextKey="test.multipart", ContextLabel="Private disk qualification")
payloads = {"core/empty": b"", "core/café.txt": b"reviewed\n",
            "boundary.bin": random.Random(17).randbytes(cap - 98 - 2 * len("boundary.bin")),
            "media/large.bin": random.Random(42).randbytes(140000)}
members = []
for name, data in payloads.items():
    target = files / name
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(data)
    members.append(dict(Path=name, Bytes=len(data), Sha256=digest(data), Group=name.split("/")[0] if "/" in name else "boundary"))
manifest = dict(SchemaVersion=1, **identity, Members=members)
manifest_path = root / "manifest.json"
manifest_path.write_bytes(canonical(manifest))
mpin = digest(manifest_path.read_bytes())
originals = {name: digest(data) for name, data in payloads.items()}


def spec(man_path, man_hash, member_list, archive=None, apin=None, limit=cap):
    kind = "archive" if archive else "explicit-files"
    selection = dict(**identity, SourceKind=kind, SourceSha256=apin if archive else man_hash, ManifestSha256=man_hash,
                     MaxPartBytes=limit, Members=sorted(member_list, key=lambda m: (m["Group"], m["Path"])))
    flags = ["--manifest", man_path, "--manifest-sha256", man_hash, "--cap", limit]
    flags += ["--archive", archive, "--archive-sha256", apin] if archive else ["--files-root", files]
    return flags, digest(canonical(selection))


ins = lambda *a, **kw: call(args.inspector, *a, **kw)
box = lambda *a, **kw: call(args.outbox, *a, **kw)
flags, approved = spec(manifest_path, mpin, members)
plan = ins("multipart-preview", *flags)
(root / "plan.json").write_bytes(canonical(plan))
check("preview matches independently computed reviewed selection", plan["SelectionSha256"] == approved)
pack = ["multipart-pack", *flags, "--output-root", out, "--approved-selection", approved]
make = ins(*pack)
idx = io_path(make["IndexPath"])
ih = digest(idx.read_bytes())
index = json.loads(idx.read_bytes())
verify = ["--index", idx, "--index-sha256", ih, "--approved-selection", approved]
check("actual index and every part within cap", ih == make["IndexSha256"] and
      max([idx.stat().st_size] + [p["Bytes"] for p in index["Parts"]]) <= cap)
check("exact cap fits original independently extractable member", index["Parts"][0]["Bytes"] == cap and
      not index["Parts"][0]["Entries"][0]["IsChunk"])
check("empty Unicode and oversized grouped source verified", len(set(p["Group"] for p in index["Parts"])) == 3 and
      any(e["IsChunk"] for p in index["Parts"] for e in p["Entries"]))
for p in index["Parts"]:
    part = idx.parent / p["FileName"]
    assert digest(part.read_bytes()) == p["Sha256"] and part.stat().st_size == p["Bytes"]
    with zipfile.ZipFile(part) as z:
        assert z.testzip() is None
        assert z.namelist() == [e["EntryName"] for e in p["Entries"]]
check("independent ZIP CRC, entry set, part digest and byte counts", True)
rec = root / "restored"
ins("multipart-reconstruct", *verify, "--destination", rec)
check("all reconstructed paths and complete SHA-256 values", {
    p.relative_to(rec).as_posix(): digest(p.read_bytes()) for p in rec.rglob("*") if p.is_file()} == originals)
check("existing reconstruction refuses overwrite",
      ins("multipart-reconstruct", *verify, "--destination", rec, ok=False)["error"] == "MULTIPART_DESTINATION_EXISTS")
times = [p.stat().st_mtime_ns for p in idx.parent.iterdir()]
retry = ins(*pack)
check("same-fingerprint output revalidated without file replacement", retry["Status"] == "REUSED_VERIFIED_SET" and
      times == [p.stat().st_mtime_ns for p in idx.parent.iterdir()])
wrong = pack.copy()
wrong[-1] = "0" * 64
check("different selection refused", "APPROVED" in ins(*wrong, ok=False)["error"])
wrong = flags.copy()
wrong[3] = "0" * 64
check("independent manifest digest required", ins("multipart-preview", *wrong, ok=False)["error"] == "MULTIPART_JSON_DIGEST")
first = files / "core/café.txt"
first.write_bytes(b"modified!")
check("same-size ordinary source drift refused on retry", "DIGEST" in ins(*pack, ok=False)["error"])
first.write_bytes(payloads["core/café.txt"])
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.CreateFileW.restype = ctypes.c_void_p
kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                              ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
handle = kernel.CreateFileW(str(first), 0x80000000, 0, None, 3, 0, None)
assert handle != ctypes.c_void_p(-1).value
try:
    check("exclusive source sharing refusal", "OPEN_REFUSED" in ins(*pack, ok=False)["error"])
finally:
    kernel.CloseHandle(ctypes.c_void_p(handle))
link = root / "alias"
os.link(first, link)
try:
    check("ordinary hard-link alias refused", "SPECIAL_OR_LINK" in ins(*pack, ok=False)["error"])
finally:
    link.unlink()

# A peer owning the same OS mutex cannot be overtaken by a second packer.
mutex_name = "Local\\NW.ArtifactHandoff.Multipart." + digest(ordinary(idx.parent).upper().encode())
kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
kernel.CreateMutexW.restype = ctypes.c_void_p
mutex = kernel.CreateMutexW(None, True, mutex_name)
assert mutex
try:
    check("concurrent fingerprint-bound pack refuses", ins(*pack, ok=False)["error"] == "MULTIPART_SET_BUSY")
finally:
    kernel.ReleaseMutex(ctypes.c_void_p(mutex))
    kernel.CloseHandle(ctypes.c_void_p(mutex))

# Exercise a real post-write failure (the serialized index exceeds a small cap).
many = []
tiny = root / "tiny"
tiny.mkdir()
for i in range(185):
    name = ("reviewed-" + str(i).zfill(4) + "-" + "x" * 80 + ".txt")
    (tiny / name).write_bytes(b"")
    many.append(dict(Path=name, Bytes=0, Sha256=digest(b""), Group="core"))
tiny_manifest = root / "tiny.json"
tiny_manifest.write_bytes(canonical(dict(manifest, Members=many)))
def tiny_pack(limit):
    f, a = spec(tiny_manifest, digest(tiny_manifest.read_bytes()), many, limit=limit)
    f[-1] = tiny
    return ["multipart-pack", *f, "--output-root", out, "--approved-selection", a], a
tiny_args, tiny_pin = tiny_pack(cap)
check("failure after part write retains uncommitted staging",
      ins(*tiny_args, ok=False)["error"] == "MULTIPART_INDEX_CAP_EXCEEDED" and
      not (out / ("set-" + tiny_pin)).exists() and len(list(out.glob("set-" + tiny_pin + ".partial-*"))) == 1)
tiny_args, _ = tiny_pack(cap * 3)
check("fresh approved cap recovers without adopting partial files", ins(*tiny_args)["Members"] == len(many))

for label, names in [("traversal", ["../x"]), ("ADS", ["x:stream"]), ("device", ["NUL.txt"]),
                     ("directory prefix", ["A", "A/x"]), ("directory case", ["A/x", "a/y"]),
                     ("duplicate", ["a", "A"]), ("noncanonical Unicode", ["e\u0301"])]:
    bad = [dict(members[0], Path=n) for n in names]
    badpath = root / "invalid.json"
    badpath.write_bytes(canonical(dict(manifest, Members=bad)))
    f, _ = spec(badpath, digest(badpath.read_bytes()), bad)
    check(label + " refused before ordinary file access", ins("multipart-preview", *f, ok=False).get("error", "").startswith("MULTIPART_"))

zpath = root / "source.zip"
excluded = b"local only"
with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as z:
    for name, data in payloads.items():
        z.writestr(name, data)
    z.writestr("private.txt", excluded)
archive_bytes = zpath.read_bytes()
apin = digest(archive_bytes)
zman = root / "archive-manifest.json"
zman.write_bytes(canonical(dict(manifest, Exclusions=[dict(Path="private.txt", Bytes=len(excluded), Sha256=digest(excluded))])))
zf, za = spec(zman, digest(zman.read_bytes()), members, zpath, apin)
zm = ins("multipart-pack", *zf, "--approved-selection", za, "--output-root", out)
check("pinned deflated ZIP, independently pinned exclusions, preserved source", digest(zpath.read_bytes()) == apin and
      zm["Members"] == len(payloads))
zrec = root / "archive-restored"
ins("multipart-reconstruct", "--index", zm["IndexPath"], "--index-sha256", zm["IndexSha256"],
    "--approved-selection", za, "--destination", zrec)
check("excluded source bytes never exported, selected bytes exact", not (zrec / "private.txt").exists() and
      all(digest((zrec / n).read_bytes()) == h for n, h in originals.items()))
unknown, _ = spec(manifest_path, mpin, members, zpath, apin)
check("unreviewed extra payload refused", ins("multipart-preview", *unknown, ok=False)["error"] == "MULTIPART_SOURCE_COVERAGE")
for label in ["bad CRC", "inconsistent local header", "link metadata", "unsupported method", "encryption", "trailing data"]:
    modified = bytearray(archive_bytes)
    central = modified.index(b"PK\x01\x02")
    if label == "bad CRC":
        modified[14] ^= 1
        modified[central + 16] ^= 1
    elif label == "inconsistent local header":
        modified[30] ^= 1
    elif label == "link metadata":
        struct.pack_into("<I", modified, central + 38, 0xa1ff << 16)
    elif label == "unsupported method":
        struct.pack_into("<H", modified, central + 10, 99)
    elif label == "encryption":
        modified[central + 8] |= 1
    else:
        modified.extend(b"X")
    altered = root / "invalid.zip"
    altered.write_bytes(modified)
    zf2, _ = spec(zman, digest(zman.read_bytes()), members, altered, digest(modified))
    check("source ZIP " + label + " refused", ins("multipart-preview", *zf2, ok=False)["error"] ==
          ("MULTIPART_SOURCE_CRC" if label == "bad CRC" else "MULTIPART_ZIP_STRUCTURE"))

badset = root / "corrupt"
shutil.copytree(idx.parent, badset)
bidx = badset / idx.name
checkset = lambda: ins("multipart-verify", "--index", bidx, "--index-sha256", digest(bidx.read_bytes()),
                       "--approved-selection", approved, ok=False)
pfile = badset / index["Parts"][0]["FileName"]
original = pfile.read_bytes()
pfile.unlink()
check("missing physical part refused", checkset()["error"] == "MULTIPART_MISSING_OUTPUT")
pfile.write_bytes(original[:-1] + b"z")
check("tampered physical part refused", bool(checkset()["error"]))
pfile.write_bytes(original)
(badset / "extra").touch()
check("extra physical part refused", checkset()["error"] == "MULTIPART_UNEXPECTED_OUTPUT")
(badset / "extra").unlink()
check("destination traversal refused", ins("multipart-reconstruct", *verify, "--destination",
      str(root) + "\\..\\escape", ok=False)["error"] == "NONCANONICAL_PATH")
for label in ("reordered", "overlap", "gap"):
    bad = copy.deepcopy(index)
    if label == "reordered":
        bad["Parts"].reverse()
    else:
        chunk = next(e for p in bad["Parts"] for e in p["Entries"] if e["Offset"] > 0)
        chunk["Offset"] += 1 if label == "gap" else -1
    bidx.write_bytes(canonical(bad))
    check("index " + label + " refused", "MISMATCH" in checkset()["error"])

# Persist a legitimate old v1 queue at one slot short of its cap.
# All legacy confirmations here are synthetic input records.
old = box("add", "--root", queue, "--file", files / "boundary.bin", "--expected-sha256", originals["boundary.bin"],
          "--context-key", "legacy", "--context-label", "Legacy test")
statepath = queue / "outbox.json"
state = json.loads(statepath.read_bytes())
template = state["Items"][0]
legacy = []
for i in range(255):
    row = dict(template, Id=f"{i+1:032x}", Status="USER_CONFIRMED_ATTACHED",
               UserConfirmedUtc="2026-01-01T00:00:00Z")
    for optional in ("CompletedUtc", "FirstHandledUtc", "FirstHandleKind", "Multipart"):
        row.pop(optional, None)
    legacy.append(row)
statepath.write_bytes(canonical(dict(SchemaVersion=1, Items=legacy)))
completed = "2026-01-01T00:00:00.0000000Z"
pub_args = ["publish-set", "--root", queue, *verify, "--completed-utc", completed]
start = time.monotonic()
partial = box(*pub_args, ok=False)
check("partial enqueue has verified set and one durable identity", partial["Failure"] == "OUTBOX_FULL" and
      sum(bool(r["Id"]) for r in partial["Items"]) == 1 and partial["LocalSet"] == "VERIFIED_LOCAL_SET")
ids = digest("\n".join(r["Id"] for r in legacy).encode())
box("archive-confirmed", "--root", queue, "--apply", "true", "--expected-ids-sha256", ids)
full = box(*pub_args)
publish_ms = round((time.monotonic() - start) * 1000)
start = time.monotonic()
repeat = box(*pub_args)
retry_ms = round((time.monotonic() - start) * 1000)
check("partial restart and duplicate-free retry preserve all IDs, SHA and completion",
      full == repeat and partial["Items"][0]["Id"] == full["Items"][0]["Id"] and
      full["Status"] == "QUEUED_MULTIPART_VERIFIED" and full["BrowserUpload"] == "NOT_VERIFIED")
badpub = pub_args.copy()
badpub[-1] = "2026-01-02T00:00:00.0000000Z"
check("changed completion refused", "IDENTITY_CONFLICT" in box(*badpub, ok=False)["error"])
check("different selection on same producer run refused", "IDENTITY_CONFLICT" in
      box("publish-set", "--root", queue, "--index", zm["IndexPath"], "--index-sha256", zm["IndexSha256"],
          "--approved-selection", za, "--completed-utc", completed, ok=False)["error"])
check("original producer files preserved", all(digest((files / n).read_bytes()) == h for n, h in originals.items()))
# Exercise archive and handled retry through the real queue writer in a second test queue.
history_queue = root / "handled-queue"
history_queue.mkdir()
history = json.loads(statepath.read_bytes())
for pos, row in enumerate(history["Items"]):
    row.update(FirstHandledUtc="2026-01-02T00:00:00Z", FirstHandleKind="COPY_ATTACHMENT")
    if pos == 0:
        row.update(Status="USER_CONFIRMED_ATTACHED", UserConfirmedUtc="2026-01-02T00:00:00Z")
(history_queue / "outbox.json").write_bytes(canonical(history))
fingerprint = digest(history["Items"][0]["Id"].encode())
box("archive-confirmed", "--root", history_queue, "--apply", "true", "--expected-ids-sha256", fingerprint)
historical_args = pub_args.copy()
historical_args[2] = history_queue
handled = box(*historical_args)
check("archived confirmed item retained by ID on retry", handled["Items"][0]["Id"] == full["Items"][0]["Id"] and
      handled["Items"][0]["State"] == "ARCHIVED_USER_CONFIRMED")
check("handled time preserved across publication retry", all(row["FirstHandledUtc"].startswith("2026-01-02")
      for row in handled["Items"][1:]))
# A pinned observed context can be compared with an exact local intent. The
# synthetic consumer-reported event remains separate from local delivery state.
url = "https://chatgpt.com/c/fixture"
intent = box("add", "--root", queue, "--file", files / "boundary.bin", "--expected-sha256", originals["boundary.bin"],
             "--context-key", "interop", "--context-label", "Interop", "--chat-url", url)
stamp = datetime.now(timezone.utc) - timedelta(seconds=5)
instant = lambda dt: dt.strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
obs = dict(SchemaVersion=1, ObserverRepo="Nobodyworld/app-clipboard-router", ObserverCommit="1"*40, ObservationId="obs-1",
           AccountId="fixture-account", ContextKey="interop", ChatUrl=url, ObservedUtc=instant(stamp), MatchingContexts=1)
obsfile, eventfile = root / "observation.json", root / "event.json"
def match(observation, event=None, ok=True):
    obsfile.write_bytes(canonical(observation))
    options = ["match-context", "--root", queue, "--item-id", intent["Id"], "--observation", obsfile,
               "--observation-sha256", digest(obsfile.read_bytes()), "--observer-commit", "1"*40,
               "--account-id", "fixture-account", "--observation-id", "obs-1"]
    if event is not None:
        eventfile.write_bytes(canonical(event))
        options += ["--receipt", eventfile, "--receipt-sha256", digest(eventfile.read_bytes()), "--consumer-commit", "2"*40]
    return box(*options, ok=ok)
check("pinned observation matches local intent only", match(obs)["ConsumerReportedState"] == "NOT_VERIFIED")
for field, value in (("MatchingContexts", 2), ("ObservedUtc", instant(stamp-timedelta(minutes=5))), ("AccountId", "different"),
                     ("ObserverCommit", "9"*40), ("ChatUrl", url+"2")):
    check("consumer rejects " + field, match(dict(obs, **{field: value}), ok=False)["error"] == "CONSUMER_CONTEXT_NOT_MATCHED")
event = dict(SchemaVersion=1, ConsumerRepo="Nobodyworld/demo-consumer", ConsumerCommit="2"*40, ObservationId="obs-1",
             AccountId="fixture-account", ChatUrl=url, ItemId=intent["Id"], Sha256=originals["boundary.bin"],
             EventId="event-1", State="ATTACHMENT_OBSERVED", ObservedUtc=instant(stamp))
matched = match(obs, event)
check("recipient evidence tracked separately", matched["ConsumerReportedState"] == "ATTACHMENT_OBSERVED" and matched["BrowserUpload"] == "NOT_VERIFIED")
check("mismatched recipient bytes refused", match(obs, dict(event, Sha256="f"*64), ok=False)["error"] == "CONSUMER_RECEIPT_NOT_MATCHED")
report = dict(kind="SYNTHETIC_REAL_FILESYSTEM", passed=cases, count=len(cases), archiveSourceSha256=apin,
              explicit=make, archive=zm, index=index, publication=full, recoveryAndPublicationMs=publish_ms,
              publicationRetryMs=retry_ms, comparativeSavings="UNKNOWN")
(root / "result.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
print("MULTIPART_DISK PASS=" + str(len(cases)) + " FAIL=0")
