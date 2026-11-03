#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2022 OpenWrt.org, based on cameo-tag.py
#
# This tool fixes the CRC32 (kernel+rootfs) found in CFE headers from
# TP-Link bcm63xx devices. It doesn't recalculate header checksums
# since CFE doesn't make any header integrity verification to boot OpenWrt.
#
# The checksum is stored inverted, big endian, at offset 0x94 or 0x98 of the
# 512 byte header. It covers the data from the end of the header up to
# rootfs_offset + rootfs_length, as computed by the CFE itself.

import argparse
import os
import struct
import zlib

READ_UNTIL_EOF = -1
CFE_HEADER_SIZE = 512


def read_buffer(offset, count):
    args.cfeimage_file.seek(offset)
    return bytearray(args.cfeimage_file.read(count))


def write_buffer(whence, buf):
    args.cfeimage_file.seek(0, whence)
    args.cfeimage_file.write(buf)


def invertcrc(buf):
    return (zlib.crc32(buf) ^ 0xffffffff).to_bytes(4, 'big')


def checksum_header(buf):
    BINCRC32 = args.crc_offset
    ROOTFSADDRESS = buf[124:128]
    ROOTFSLEN = buf[128:132]
    IMLEN = struct.unpack('>i', ROOTFSADDRESS)[0] + struct.unpack('>i', ROOTFSLEN)[0] + CFE_HEADER_SIZE
    buf[BINCRC32:BINCRC32+4] = invertcrc(buf[CFE_HEADER_SIZE:IMLEN])
    return buf


parser = argparse.ArgumentParser(description='Insert CRC in tplink CFE firmware tags.')
parser.add_argument('cfeimage_file', type=argparse.FileType('r+b'))
# crc_offset is 148 (0x94) or 152 (0x98)
parser.add_argument('crc_offset', type=lambda x: int(x, 0))
args = parser.parse_args()

args.cfeimage_file.seek(0, os.SEEK_END)
if args.cfeimage_file.tell() <= CFE_HEADER_SIZE:
    raise ValueError(f"CFE image must be larger than {CFE_HEADER_SIZE} bytes")

buf = checksum_header(read_buffer(0, READ_UNTIL_EOF))
write_buffer(os.SEEK_SET, buf)
