# OpenEncrypt on RISC-V Linux

On a 640 × 400 virtual desktop, a long folder path left just four pixels of the **Encrypt** button on screen. The compact layout keeps the whole button and the instructions visible at the same text size. We tested the portable Python source under QEMU. Physical hardware and a packaged RISC-V build remain untested.

[Download the illustrated recovery guide preview (PDF, two pages)](risc-v-guide.pdf) for the Mac-to-Linux steps and a closer look at the layout fix.

| Before | After |
| --- | --- |
| ![The bottom of the screen cuts through Encrypt after a 150-character folder path wraps over four lines.](images/risc-v-before.png) | ![A single scrollable path leaves both password fields, Encrypt and the instructions in view.](images/risc-v-after.png) |

## What changed

On displays up to 540 pixels high, the window skips its duplicate heading, reduces padding and shows the selected path in a read-only field. The end of the path is visible first. Use the arrow keys in the field to inspect the rest. The change is confined to the desktop interface.

The screenshots show app windows at 640 × 400 and 144 dpi. The button ran from pixel 396 to 431 in the old layout. In the new layout it ends at 246, leaving 154 pixels to the bottom edge. The status message ends at 304. Measurements start at the top of the screen and exclude the final coordinate.

| Virtual desktop | Text setting | Original button bottom | Updated button bottom | Updated message bottom |
| --- | ---: | ---: | ---: | ---: |
| 640 × 400 | 96 dpi | 322 px | 197 px | 224 px |
| 640 × 400 | 144 dpi | 431 px | 246 px | 304 px |
| 1280 × 800 | 96 dpi | 322 px | 322 px | 349 px |
| 1280 × 800 | 144 dpi | 432 px | 432 px | 490 px |
| 1280 × 800 | 192 dpi | 599 px | 599 px | 705 px |

These rows use the same 150-character path. We also checked the initial window, a short folder path and a path containing accented characters. The updated controls fit in all 20 cases. All 12 measurements at 1280 × 800 were unchanged. The smaller workspace is a stress test, independent of any device's default configuration.

## Reproduce the failure and the fix

Start in the [portable source directory](../portable) with Python 3, Tk, argon2-cffi, cryptography, DejaVu Sans, Xvfb and xauth available. Run the following command on Linux.

```sh
xvfb-run -a -s "-screen 0 640x400x24 -dpi 144 -nolisten tcp" \
  python3 -m unittest discover -s tests -p test_small_screen.py -v
```

The [regression test](../portable/tests/test_small_screen.py) supplies a fictional folder selection and checks the app's real widgets. It reads no user files. The same test failed against [the previous source](https://github.com/webnomous/OpenEncrypt/tree/e558865643fa7a7082467380de3f28635bc2158d/portable) and passed after the change.

We used QEMU 11.1.4 with one virtual riscv64 CPU, 3,328 MiB of RAM, Ubuntu 24.04 packages, Python 3.12.3, Tk 8.6.14 and DejaVu Sans 10 pt. The guest had no network access. Xvfb ran without a window manager. Font metrics, panels and window borders can change results on a desktop.

## Restoring files from a Mac

We used the Swift implementation on an Apple silicon Mac to encrypt a folder containing five fictional invoices totaling 1,400 bytes. The portable implementation restored them on emulated RISC-V Linux. We also encrypted the folder on Linux and restored it on the Mac. Every filename, byte and SHA-256 hash matched both ways.

After the layout change, we ran the desktop app at 1280 × 800 and 144 dpi with the original Mac archive. The test supplied the file and password automatically. All five files matched again. The app's peak resident memory was 2.04 GiB with the standard 2 GiB key derivation setting. Leave room for the operating system and desktop as well.

## What still needs a physical device

On a [Lichee Console 4A](https://wiki.sipeed.com/hardware/en/lichee/th1520/lcon4a/lcon4a.html), we want to check the seven-inch touchscreen, keyboard and usable Debian desktop at two text sizes. We also want to measure memory use and restore a folder from a USB drive after restarting. We have not yet tested on a physical Console.

If you try the source on a small RISC-V desktop, useful details include your board, desktop environment, usable window dimensions and text settings. Use sample folders and keep personal paths, passwords and file contents private.
