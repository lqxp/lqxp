#!/usr/bin/env python3
"""Writes the hostile image fixtures of crates/qxp-core/tests/data/media.

Every image is drawn here (gradients, no photo), so the files carry no third
party content. The metadata is planted on purpose: GPS position, camera
make and serial number, author, XMP, IPTC, ICC profile, timestamps.

    python3 scripts/gen-media-fixtures.py

Needs Pillow (tested with 12.3.0, built with libwebp and littlecms). An
existing file is never overwritten: tests/media.rs pins the SHA-256 of each
one, so a new Pillow cannot change them silently.
"""

import io
import os
import struct
import sys
import zlib

from PIL import Image, ImageCms, PngImagePlugin

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "crates", "qxp-core", "tests", "data", "media")

GPS = {
    1: "N", 2: (48.0, 51.0, 29.0),  # GPSLatitude
    3: "E", 4: (2.0, 17.0, 40.0),  # GPSLongitude
    6: 35.0,  # GPSAltitude
}
XMP = (
    b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
    b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
    b'<rdf:Description xmlns:exif="http://ns.adobe.com/exif/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/"'
    b' exif:GPSLatitude="48,51.48N" exif:GPSLongitude="2,17.67E" dc:creator="Alice Example"/>'
    b'</rdf:RDF></x:xmpmeta><?xpacket end="w"?>'
)


def gradient(w, h, mode="RGB"):
    img = Image.new(mode, (w, h))
    px = img.load()
    for y in range(h):
        for x in range(w):
            c = (x * 255 // max(1, w - 1), y * 255 // max(1, h - 1), 128)
            px[x, y] = c + (200,) if mode == "RGBA" else c
    return img


def exif(orientation=None):
    e = Image.Exif()
    e[0x010F] = "ExampleCam"  # Make
    e[0x0110] = "Model 7"  # Model
    e[0x0132] = "2026:10:31 09:41:00"  # DateTime
    if orientation:
        e[0x0112] = orientation
    e.get_ifd(0x8769)[0xA431] = "SN-0042-7731"  # BodySerialNumber
    e.get_ifd(0x8825).update(GPS)
    return e.tobytes()


def icc():
    return ImageCms.ImageCmsProfile(ImageCms.createProfile("sRGB")).tobytes()


def iptc_app13():
    # IPTC IIM 2:90 City and 2:80 By-line inside a Photoshop 8BIM 0x0404 resource.
    iim = b""
    for tag, value in ((90, b"Paris"), (80, b"Alice Example")):
        iim += b"\x1c\x02" + bytes([tag]) + struct.pack(">H", len(value)) + value
    if len(iim) % 2:
        iim += b"\x00"
    res = b"8BIM" + struct.pack(">H", 0x0404) + b"\x00\x00" + struct.pack(">I", len(iim)) + iim
    body = b"Photoshop 3.0\x00" + res
    return b"\xff\xed" + struct.pack(">H", len(body) + 2) + body


def jpeg_gps():
    buf = io.BytesIO()
    gradient(32, 16).save(buf, "JPEG", quality=80, exif=exif(orientation=6), xmp=XMP, icc_profile=icc(),
                          comment=b"shot by Alice at home")
    data = buf.getvalue()
    # IPTC right after SOI, as Photoshop writes it.
    return data[:2] + iptc_app13() + data[2:]


def jpeg_progressive_metadata_between_scans():
    buf = io.BytesIO()
    gradient(32, 16).save(buf, "JPEG", quality=80, progressive=True)
    data = buf.getvalue()
    first = data.index(b"\xff\xda")
    second = data.index(b"\xff\xda", first + 2)
    com = b"GPS 48.8581N 2.2944E"
    segment = b"\xff\xfe" + struct.pack(">H", len(com) + 2) + com
    return data[:second] + segment + data[second:]


def png_chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)


def png_meta():
    info = PngImagePlugin.PngInfo()
    info.add_text("Author", "Alice Example")
    info.add_text("Comment", "home, 48.8581N 2.2944E", zip=True)
    info.add_itxt("XML:com.adobe.xmp", XMP.decode())
    info.add(b"tIME", struct.pack(">HBBBBB", 2026, 10, 31, 9, 41, 0))
    buf = io.BytesIO()
    gradient(24, 12, "RGBA").save(buf, "PNG", pnginfo=info, exif=exif(), icc_profile=icc(), dpi=(300, 300))
    data = buf.getvalue()
    # A private ancillary chunk a camera app could add: kept by nothing.
    end = data.rindex(b"IEND") - 4
    return data[:end] + png_chunk(b"prVt", b"device=SN-0042-7731") + data[end:]


def webp_meta():
    buf = io.BytesIO()
    gradient(20, 10).save(buf, "WEBP", quality=80, exif=exif(), xmp=XMP, icc_profile=icc())
    return buf.getvalue()


def main():
    os.makedirs(OUT, exist_ok=True)
    files = {
        "gps-orient6.jpg": jpeg_gps(),
        "progressive-com-between-scans.jpg": jpeg_progressive_metadata_between_scans(),
        "meta.png": png_meta(),
        "meta.webp": webp_meta(),
    }
    for name, data in files.items():
        path = os.path.join(OUT, name)
        if os.path.exists(path):
            print("kept", name)
            continue
        with open(path, "wb") as f:
            f.write(data)
        print("wrote", name, len(data), "bytes")


if __name__ == "__main__":
    sys.exit(main())
