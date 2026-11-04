#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2022 OpenWrt.org, based on cameo-tag.py
#
# This tool finishes the CFE images of TP-Link bcm63xx/bmips devices.
#
# The TP-Link CFE (1.0.38-116.174 on the Archer VR400) flashes two files:
#
#  * "kernel": the 0x200 byte TP-Link tag followed by the lzma kernel, written
#    to the start of the firmware partition and padded up to the rootfs;
#  * "rootfs": the squashfs, written to 0x20200 + rootfs_ofs, i.e. the CFE
#    counts rootfs_ofs from the end of the tag.
#
# mktplinkfw2 stores the offset of the rootfs relative to the start of the
# file (which includes the tag), so it is 0x200 too large for the CFE; and
# mtdsplit_tplink uses the same field as an offset into the firmware
# partition, where the rootfs has to start on an erase block boundary. The
# field is therefore rewritten to part_ofs - 0x200, where part_ofs is the
# aligned rootfs offset counted from the tag.
#
# On top of that two checksums live in the tag:
#
#  * crc32 at 0x94 or 0x98: inverted, big endian, over the bytes from the end
#    of the tag up to rootfs_ofs + rootfs_len, which is everything from the
#    kernel to the end of the rootfs;
#  * md5sum1 at 0x40: the md5 of the same range with the md5sum1 field
#    replaced by a salt, the "boot" salt when boot_len is non-zero (this is
#    what mktplinkfw2's get_md5() computes, with the length it wrote) and the
#    "normal" one otherwise. It has to be written after the crc32, because
#    writing the crc32 into the tag invalidates an md5 that was computed
#    before it.
#
# The rootfs file, however, ends with the jffs2 end-of-filesystem marker that
# padjffs2 appends behind the erase block aligned squashfs. That marker is
# the first word of rootfs_data, so the first jffs2 format on the device
# overwrites it, and both checksums have to stop in front of it: rootfs_len
# is therefore the padded squashfs, and the CFE still writes the whole rootfs
# file, marker included, because it flashes the file it was given.
#
# Nothing may follow the rootfs in a CFE-flashable image, except the
# sysupgrade metadata trailer, which is appended after this script has run
# and is outside the range of both checksums. The kernel and rootfs files the
# CFE expects can be extracted with --extract.

import argparse
import hashlib
import os
import struct
import sys
import zlib

CFE_HEADER_SIZE = 0x200

MD5SUM1_OFFSET = 0x40
MD5SUM1_LEN = 16
KERNEL_LEN_OFFSET = 0x78
ROOTFS_OFS_OFFSET = 0x7c
ROOTFS_LEN_OFFSET = 0x80
BOOT_LEN_OFFSET = 0x88

SALT_NORMAL = bytes.fromhex('dcd73aa5c39598fbdcd9e7f40eae4737')
SALT_BOOT = bytes.fromhex('8cef335fd5c5cefaac9c28dab2e90f42')

SQUASHFS_MAGIC = b'hsqs'
JFFS2_END_MARKER = bytes.fromhex('deadc0de')


def get_u32(buf, offset):
    return struct.unpack('>I', buf[offset:offset + 4])[0]


def set_u32(buf, offset, value):
    buf[offset:offset + 4] = struct.pack('>I', value)


def invertcrc(buf):
    return (zlib.crc32(buf) ^ 0xffffffff) & 0xffffffff


def rootfs_offset(buf, block_size):
    """Offset of the squashfs counted from the start of the image."""
    offset = CFE_HEADER_SIZE + get_u32(buf, KERNEL_LEN_OFFSET)
    start = (offset + block_size - 1) & ~(block_size - 1)
    # mktplinkfw2 aligns the rootfs to the block size counted from the kernel
    # file, which can put it one block below the aligned kernel end. Accept
    # both, but nothing further.
    for candidate in (start, start - block_size):
        if candidate >= offset and \
           buf[candidate:candidate + 4] == SQUASHFS_MAGIC:
            return candidate
    sys.exit("no squashfs at 0x%x or 0x%x, is the image aligned to 0x%x?"
             % (start, start - block_size, block_size))


def fix_rootfs_offset(buf, block_size):
    """Store rootfs_ofs the way the CFE and mtdsplit_tplink read it."""
    part_ofs = rootfs_offset(buf, block_size)
    set_u32(buf, ROOTFS_OFS_OFFSET, part_ofs - CFE_HEADER_SIZE)
    return part_ofs


def rootfs_length(buf, part_ofs, block_size):
    """Length of the rootfs that the checksums have to cover.

    mktplinkfw2 stores the size of the rootfs file, but that file ends with
    the jffs2 end-of-filesystem marker padjffs2 appends behind the erase block
    aligned squashfs. The marker is the first word of rootfs_data and the
    first jffs2 format overwrites it, so a checksum that covers it stops
    matching as soon as the overlay has been formatted. Cover the padded
    squashfs only: the marker therefore has to sit exactly on the erase block
    boundary that mtdsplit_squashfs uses as the start of rootfs_data.
    """
    length = get_u32(buf, ROOTFS_LEN_OFFSET)
    avail = len(buf) - part_ofs

    if length > avail:
        sys.exit("rootfs_len 0x%x reaches past the end of the rootfs part "
                 "(0x%x), wrong image?" % (length, avail))

    if length + 4 <= avail and \
       buf[part_ofs + length:part_ofs + length + 4] == JFFS2_END_MARKER:
        # Already rewritten by an earlier run of this script.
        pass
    elif length >= 4 and \
            buf[part_ofs + length - 4:part_ofs + length] == JFFS2_END_MARKER:
        length -= 4

    if length % block_size:
        sys.exit("rootfs_len 0x%x is not a multiple of the erase block size "
                 "0x%x, is the rootfs padded to it?" % (length, block_size))

    if buf[part_ofs:part_ofs + 4] == SQUASHFS_MAGIC:
        bytes_used = struct.unpack('<Q', buf[part_ofs + 0x28:
                                           part_ofs + 0x30])[0]
        rootfs_data = (bytes_used + block_size - 1) & ~(block_size - 1)
        if length > rootfs_data:
            sys.exit("rootfs_len 0x%x covers 0x%x bytes of rootfs_data "
                     "(starts at 0x%x), the checksums would stop matching "
                     "after the first jffs2 format"
                     % (length, length - rootfs_data, rootfs_data))

    return length


def checksum_header(buf, part_ofs, rootfs_len, crc_offset):
    end = part_ofs + rootfs_len
    if end > len(buf):
        sys.exit("rootfs ends at 0x%x, past the end of the image (0x%x)"
                 % (end, len(buf)))
    set_u32(buf, crc_offset, invertcrc(buf[CFE_HEADER_SIZE:end]))


def checksum_md5(buf, end):
    """md5 over the image the tag describes, i.e. without the tail marker.

    mktplinkfw2's get_md5() hashes the buffer it wrote, which is the tag, the
    kernel and the rootfs file; the CFE hashes the file it was given and the
    bootloader compares the field against the image it read. Both lengths are
    the one from the tag, so the md5 has to stop where the crc32 stops.
    """
    boot_len = get_u32(buf, BOOT_LEN_OFFSET)
    salt = SALT_BOOT if boot_len else SALT_NORMAL
    tmp = bytearray(buf[:end])
    tmp[MD5SUM1_OFFSET:MD5SUM1_OFFSET + MD5SUM1_LEN] = salt
    buf[MD5SUM1_OFFSET:MD5SUM1_OFFSET + MD5SUM1_LEN] = \
        hashlib.md5(bytes(tmp)).digest()


parser = argparse.ArgumentParser(description='Fix the checksums of TP-Link '
                                             'CFE firmware images.')
parser.add_argument('cfeimage_file', type=argparse.FileType('r+b'))
# crc_offset is 148 (0x94) or 152 (0x98)
parser.add_argument('crc_offset', type=lambda x: int(x, 0))
parser.add_argument('--block-size', type=lambda x: int(x, 0), default=0x10000,
                    help='erase block size the rootfs is aligned to')
parser.add_argument('--extract', choices=('kernel', 'rootfs'),
                    help='write the part of the image the CFE flashes')
parser.add_argument('--output', type=argparse.FileType('wb'),
                    help='output file for --extract')
args = parser.parse_args()

if bool(args.extract) != bool(args.output):
    parser.error('--extract and --output have to be used together')

args.cfeimage_file.seek(0, os.SEEK_END)
if args.cfeimage_file.tell() <= CFE_HEADER_SIZE:
    raise ValueError(f"CFE image must be larger than {CFE_HEADER_SIZE} bytes")

args.cfeimage_file.seek(0, os.SEEK_SET)
buf = bytearray(args.cfeimage_file.read())

part_ofs = fix_rootfs_offset(buf, args.block_size)
rootfs_len = rootfs_length(buf, part_ofs, args.block_size)
set_u32(buf, ROOTFS_LEN_OFFSET, rootfs_len)
checksum_header(buf, part_ofs, rootfs_len, args.crc_offset)
checksum_md5(buf, part_ofs + rootfs_len)

args.cfeimage_file.seek(0, os.SEEK_SET)
args.cfeimage_file.write(buf)

if args.extract == 'kernel':
    args.output.write(buf[0:part_ofs])
elif args.extract == 'rootfs':
    # The CFE flashes the rootfs file as it is, so keep the jffs2 end marker:
    # it has to reach flash to make fstools format the overlay area.
    args.output.write(buf[part_ofs:])
