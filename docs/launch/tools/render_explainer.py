#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Render a silent product explainer from actual app captures using FFmpeg.

No screenshots are redrawn. Motion, titles and a labeled conceptual connection
diagram are composed around real UI images. Raw capabilities are never read.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def run(command):
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preview", action="store_true", help="Render one second of each scene for QA")
    args = parser.parse_args()
    root_source = Path(__file__).resolve().parents[3]
    story = root_source / "site/story"
    assets = story / "assets"
    scenes = json.loads((story / "scenes.json").read_text(encoding="utf-8"))
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise SystemExit("FFmpeg is required.")
    fonts = [Path("C:/Windows/Fonts/arial.ttf"), Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")]
    font = next((p for p in fonts if p.is_file()), None)
    if not font:
        raise SystemExit("Install Arial or DejaVu Sans before rendering.")
    font_filter = str(font).replace("\\", "/").replace(":", r"\:")
    bold_candidates = [font.parent / "arialbd.ttf", font.parent / "DejaVuSans-Bold.ttf"]
    bold = next((p for p in bold_candidates if p.is_file()), font)
    bold_filter = str(bold).replace("\\", "/").replace(":", r"\:")
    work = Path(tempfile.mkdtemp(prefix="autoyou-connect-film-"))

    def text_filter(key, content, size, x, y, color="17191c", spacing=10):
        if not content.isascii():
            raise ValueError("Film copy must use ASCII")
        file = work / (key + ".txt")
        # CRLF is interpreted as two line breaks by some drawtext builds.
        file.write_bytes(content.encode("utf-8"))
        path = str(file).replace("\\", "/").replace(":", r"\:")
        selected_font = bold_filter if size >= 48 else font_filter
        return f"drawtext=fontfile='{selected_font}':textfile='{path}':fontsize={size}:fontcolor=0x{color}:x={x}:y={y}:line_spacing={spacing}"

    # Preserve real screen motion, explicitly looped in the film. The capture
    # timestamps document its source; this is never a WAN timing measurement.
    frame_dir = assets / "game-frames"
    motion = assets / "game-excerpt.mp4"
    if frame_dir.is_dir():
        stamps = json.loads((assets / "game-frame-times.json").read_text())
        fps = (len(stamps) - 1) * 1000 / max(1, stamps[-1] - stamps[0])
        run([ffmpeg, "-y", "-loglevel", "error", "-framerate", str(fps), "-i", str(frame_dir / "%03d.jpg"),
             "-vf", "pad=ceil(iw/2)*2:ceil(ih/2)*2,fps=24", "-an", "-c:v", "libx264", "-crf", "21", "-pix_fmt", "yuv420p",
             "-movflags", "+faststart", str(motion)])
    clips = []
    starts = []
    elapsed = 0
    for i, scene in enumerate(scenes):
        duration = 1 if args.preview else scene["seconds"]
        starts.append(elapsed)
        elapsed += duration
        command = [ffmpeg, "-y", "-loglevel", "error", "-f", "lavfi", "-i", f"color=c=0xf5f1e8:s=1920x1080:r=24:d={duration}"]
        filters = ["[0:v]format=yuv420p[base]"]
        if scene["image"]:
            if scene["id"] == "play" and motion.is_file():
                command += ["-stream_loop", "-1", "-i", str(motion)]
                filters += ["[1:v]scale=-2:800,setsar=1[screen]", "[base][screen]overlay=x='1120+12*exp(-t*2)':y=122:shortest=1[view]"]
            else:
                command += ["-loop", "1", "-i", str(assets / scene["image"])]
                filters += ["[1:v]scale=1140:-2,setsar=1[screen]", "[base][screen]overlay=x='710+12*exp(-t*2)':y=180:shortest=1[view]"]
        else:
            # Original motion graphics, clearly labeled as an illustration.
            graph = "[base]drawbox=x=760:y=380:w=290:h=180:color=0xe6ddf7:t=fill,drawbox=x=1440:y=380:w=350:h=180:color=0xd7e9dd:t=fill,drawbox=x=1050:y=460:w=390:h=3:color=0x6340dc:t=fill"
            graph += "," + text_filter(f"{i}-host", "YOUR COMPUTER", 24, 790, 420)
            graph += "," + text_filter(f"{i}-peer", "INVITED CONTACT", 24, 1470, 420)
            graph += "," + text_filter(f"{i}-app", "Local web app", 21, 790, 475, "56575d")
            graph += "," + text_filter(f"{i}-browser", "Their browser", 21, 1470, 475, "56575d")
            graph += "," + text_filter(f"{i}-path", "Direct or encrypted relay", 24, 1070, 590, "6340dc")
            graph += f",drawtext=fontfile='{font_filter}':text='>':fontsize=36:fontcolor=0x6340dc:x='1050+mod(t*125,365)':y=434[view]"
            filters.append(graph)
        labels = [text_filter(f"{i}-brand", "AUTOYOU CONNECT", 24, 80, 66, "6340dc"),
                  text_filter(f"{i}-label", scene["label"], 16, 80, 190, "6340dc"),
                  text_filter(f"{i}-title", scene["title"], 68, 80, 265, spacing=14),
                  text_filter(f"{i}-body", scene["body"], 24, 84, 635, "56575d", spacing=12),
                  text_filter(f"{i}-detail", scene["detail"], 18, 710, 945, "56575d"),
                  text_filter(f"{i}-scope", "Real UI captures: two local demo profiles on Windows. Edited timing, not an internet benchmark.", 17, 80, 1018, "56575d"),
                  text_filter(f"{i}-counter", f"{i+1:02d} / {len(scenes):02d}", 20, 1710, 69, "6340dc")]
        filters.append("[view]" + ",".join(labels) + "[out]")
        clip = work / f"scene-{i:02d}.mp4"
        command += ["-filter_complex", ";".join(filters), "-map", "[out]", "-t", str(duration), "-an",
                    "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-profile:v", "high", "-pix_fmt", "yuv420p", "-r", "24", str(clip)]
        try:
            run(command)
        except subprocess.CalledProcessError as error:
            raise SystemExit(error.stderr.decode("utf-8", errors="replace")) from error
        clips.append(clip)
        print(f"Rendered chapter {i+1}/{len(scenes)}", flush=True)
    listing = work / "clips.txt"
    listing.write_text("\n".join("file '" + str(clip).replace("\\", "/") + "'" for clip in clips), encoding="utf-8")
    output = story / ("explainer-preview.mp4" if args.preview else "autoyou-connect-explainer.mp4")
    run([ffmpeg, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-c", "copy", "-an", "-movflags", "+faststart", str(output)])
    if not args.preview:
        def clock(seconds):
            return f"{seconds//3600:02d}:{seconds%3600//60:02d}:{seconds%60:02d}.000"
        captions = ["WEBVTT", ""]
        for scene, start in zip(scenes, starts):
            captions += [f"{clock(start)} --> {clock(start + scene['seconds'])}",
                         scene["title"].replace("\n", " "), scene["body"].replace("\n", " "), ""]
        (story / "captions.vtt").write_bytes("\n".join(captions).encode("utf-8"))
    print(f"Rendered silent explainer: {elapsed} seconds, {output.name}")
    # The source inputs are retained; intermediate renders are explicitly under
    # a unique temporary directory and may be inspected after this process exits.


if __name__ == "__main__":
    main()
