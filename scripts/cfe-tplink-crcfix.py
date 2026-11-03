#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2022 OpenWrt.org, based on cameo-tag.py
#
# This tool fixes the CRC32 (kernel+rootfs) found in CFE headers from
# TP-Link bcm63xx devices.
#
# The checksum is stored inverted, big endian, at offset 0x94 or 0x98 of the
# 512 byte header. It covers the data from the end of the header up to
# rootfs_offset + rootfs_length, as computed by the CFE itself.
#
# The TP-Link CFE of the Archer VR400 (1.0.38-116.174) also verifies md5sum1
# at 0x40 of the header: it is an MD5 over the *whole* image with the md5sum1
# field replaced by a salt, the "boot" salt when boot_len is non-zero (this is
# what mktplinkfw2's get_md5() computes). Writing the CRC after mktplinkfw2
# has already filled in md5sum1 therefore invalidates the md5 and the
# bootloader answers "Image md5 checksum is not correct", so the md5 is
# recalculated here, after the CRC.
#
# Everything that follows in the image has to stay outside the md5: the
# sysupgrade trailer appended by Build/append-metadata is covered by fwtool's
# own checksum, which is only valid when the trailer is written last. That is
# why the CFE-flashable image is built without it.

import argparse
import hashlib
import os
import struct
import zlib

READ_UNTIL_EOF = -1
CFE_HEADER_SIZE = 512

MD5SUM1_OFFSET = 0x40
MD5SUM1_LEN = 16
BOOT_LEN_OFFSET = 0x88
SALT_NORMAL = bytes.fromhex('dcd73aa5c39598fbdcd9e7f40eae4737')
SALT_BOOT = bytes.fromhex('8cef335fd5c5cefaac9c28dab2e90f42')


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
    # The range may run past the end of a partially filled image (the CFE
    # rounds it up to a block), only the written bytes can be checksummed.
    if IMLEN > len(buf):
        IMLEN = len(buf)
    buf[BINCRC32:BINCRC32+4] = invertcrc(buf[CFE_HEADER_SIZE:IMLEN])
    return buf


def checksum_md5(buf):
    boot_len = struct.unpack('>i', buf[BOOT_LEN_OFFSET:BOOT_LEN_OFFSET+4])[0]
    salt = SALT_BOOT if boot_len else SALT_NORMAL
    tmp = bytearray(buf)
    tmp[MD5SUM1_OFFSET:MD5SUM1_OFFSET+MD5SUM1_LEN] = salt
    buf[MD5SUM1_OFFSET:MD5SUM1_OFFSET+MD5SUM1_LEN] = hashlib.md5(bytes(tmp)).digest()
    return buf


parser = argparse.ArgumentParser(description='Insert CRC in tplink CFE firmware tags.')
parser.add_argument('cfeimage_file', type=argparse.FileType('r+b'))
# crc_offset is 148 (0x94) or 152 (0x98)
parser.add_argument('crc_offset', type=lambda x: int(x, 0))
args = parser.parse_args()

args.cfeimage_file.seek(0, os.SEEK_END)
if args.cfeimage_file.tell() <= CFE_HEADER_SIZE:
    raise ValueError(f"CFE image must be larger than {CFE_HEADER_SIZE} bytes")

buf = read_buffer(0, READ_UNTIL_EOF)
buf = checksum_header(buf)
buf = checksum_md5(buf)
write_buffer(os.SEEK_SET, buf)
