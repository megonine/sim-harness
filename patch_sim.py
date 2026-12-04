#!/usr/bin/env python3
"""Patch device iOS Mach-O dylibs so they can be loaded in the iOS Simulator.

Changes LC_BUILD_VERSION.platform from 2 (iOS) to 7 (iOS Simulator); this is the
same transform used by github.com/bogo/arm64-to-sim for binaries that already
carry LC_BUILD_VERSION. The arm64 code itself is identical on an arm64 simulator.
"""
import struct
import sys


def patch(path):
    d = bytearray(open(path, 'rb').read())
    if struct.unpack_from('<I', d, 0)[0] != 0xfeedfacf:
        raise SystemExit('%s: not a 64-bit little-endian Mach-O' % path)
    ncmds = struct.unpack_from('<I', d, 16)[0]
    off = 32
    n = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', d, off)
        if cmd == 0x32:  # LC_BUILD_VERSION
            platform = struct.unpack_from('<I', d, off + 8)[0]
            struct.pack_into('<I', d, off + 8, 7)  # PLATFORM_IOSSIMULATOR
            print('  %s: LC_BUILD_VERSION platform %d -> 7' % (path, platform))
            n += 1
        off += cmdsize
    if n == 0:
        print('  %s: WARNING no LC_BUILD_VERSION found' % path)
    open(path, 'wb').write(d)
    print('  %s: patched %d command(s)' % (path, n))


if __name__ == '__main__':
    for p in sys.argv[1:]:
        patch(p)
