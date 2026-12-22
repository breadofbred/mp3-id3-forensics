# MP3 ID3 forensics

Finding the images that hide data inside an MP3 file, by comparing it with a clean copy. A Python scripting assignment.

`pyMP3py3.py` was written by **Chet Hosmer, Python Forensics, Inc.** and was supplied with the assignment. It is included unchanged under the permission notice at the top of the file. The analysis below is mine. The two MP3 files are not included.

Write-up: https://oaklyherrington.wahoo-bonytongue.ts.net/projects/mp3-forensics.html

## Findings

| | Clean (`EO.mp3`) | Suspect (`ES.mp3`) |
| --- | --- | --- |
| File size | 4,888,576 bytes | 5,226,496 bytes |
| ID3 tag size | 231,895 bytes | 569,815 bytes |
| Images | 3 | 4 |

Two text frames exist only in the suspect file:

- `TPUB` = `jphs`, which points to JP Hide & Seek, a JPEG steganography tool
- `TSSE` = `rich jet`, a hint to the passphrase

Hashing every carved image separates the altered ones:

| Suspect image | Size (bytes) | MD5 | Against the clean file |
| --- | --- | --- | --- |
| 1, 600x600 | 171,831 | `0f5f2729...` | Identical to image 1 |
| 2, 303x255 | 29,816 | `cff6e77b...` | Identical to image 3 |
| 3, 2398x2023 | 338,186 | `3931a73f...` | **New** |
| 4, 300x300 | 19,526 | `1f8fcd15...` | **Altered copy of image 2** |

Images 3 and 4 are the carriers. JP Hide & Seek's `jpseek` recovers a file from each. The hint was two passphrases, one per image:

| Carrier | Passphrase | Recovered file |
| --- | --- | --- |
| Image 3 | `jet` | JPEG photo of a stealth jet, 46,065 bytes |
| Image 4 | `rich` | Text list of 20 of the world's richest people, 1,342 bytes |

## Run it

```
python pyMP3py3.py file.mp3
```

It prints every ID3 frame and saves embedded JPEGs to `./images/`.

## Suggested improvements to the script

- Read the header flags with `0x80`, `0x40` and `0x20`. The current masks are wrong, and two of them share one.
- Treat ID3v2.4 frame sizes as synchsafe integers.
- Save PNG and other image types, not only JPEG.
- Decode text frames by their declared encoding, so UTF-16 titles are not cut off.
- Hash every carved image and the source file.
- Name images by picture type. The list is already in the script but unused.
- Extract embedded objects (`GEOB`), and flag private frames, comments and data after the tag.
