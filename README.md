# AoQin Ransomware Recovery

A free tool for victims of the AoQin ransomware. It rebuilds files that end in `.AOQIN` and recovers the data the ransomware left unencrypted.

## What the Tool Does

AoQin encrypts every file with its own keys, and the encrypted part cannot be unlocked without the attackers' private key. This tool is therefore not a decryptor. By default, however, AoQin encrypts only the first 20 percent of most files and leaves the rest untouched. The tool puts the untouched part back at its original position, fills the lost part with zeros and then extracts whatever in each file can still be used.

The tool never changes the encrypted files. Everything it recovers is written to a separate folder.

## Before You Start

1. Make an image of the affected disks and stop writing to them.
2. Check whether Windows shadow copies survived on each machine. AoQin deletes them with a single command that can fail, and a surviving shadow copy returns files in full.
3. Work on copies of the `.AOQIN` files and keep the originals. If the attackers' key ever becomes public, the originals will be needed to decrypt the files completely.

## Requirements

Python 3.8 or later. No other package is needed.

## Usage

First run the tool in dry-run mode. It lists the encrypted files it finds, shows the encryption share the attackers used and estimates how much can be recovered, without writing anything.

```bash
python3 aoqin_recover.py /path/to/encrypted --dry-run --report report.json
```

Then run it again with an output folder.

```bash
python3 aoqin_recover.py /path/to/encrypted -o /path/to/recovered
```

On Windows, use `python` instead of `python3` and Windows paths such as `D:\encrypted`. The output folder must not be inside the input folder.

## Options

| Option | Effect |
| :--- | :--- |
| `-o`, `--out` | Folder for recovered files, required unless `--dry-run` is used |
| `--dry-run` | Reads and checks the files and writes nothing except the report |
| `--report` | Path of the JSON report, written to the output folder by default |
| `--fill marker` | Fills the lost part with a visible marker instead of zeros |
| `--no-salvage` | Only rebuilds the files and skips format-specific recovery |
| `--no-repair` | Leaves the lost part empty instead of writing a replacement header into it |
| `--privkey` | Decrypts files completely if the attackers' private key ever becomes public |
| `--keyscan` | Experimental search of a memory image or `pagefile.sys` for file keys |
| `-q`, `--quiet` | Prints nothing while running |

## Output

For every encrypted file, the output folder contains the file rebuilt at its original size under its original name. Where the tool can extract more, it adds a folder ending in `.salvaged` with the recovered contents, and for archives and Office documents a repaired copy with `.rebuilt` in its name. The JSON report lists, for every file, the encryption share, the share of bytes recovered and a rating of `full`, `partial-structured`, `partial-raw` or `none`.

## What to Expect by File Type

| File type | What can be recovered |
| :--- | :--- |
| ZIP archives, Word, Excel and PowerPoint files, OpenDocument files | The files inside the archive that lie outside the encrypted part, each checked against its checksum, plus a repaired copy of the archive or document |
| PDF | Text and JPEG images from the parts of the document outside the encrypted part |
| SQLite databases | Individual table rows, written to `carved_rows.jsonl`. The database itself no longer opens |
| MP4 and MOV video | The video data, with a replacement header written into the lost part when the file's index lies outside it. Playback is not guaranteed |
| VHD virtual disks | The NTFS boot sector, restored from its backup copy, so that files inside the disk can often be read |
| VHDX virtual disks | A report on the damaged structures and the NTFS data that survives |
| SQL Server MDF files | A count of the database pages that survive |
| JPEG photos | Usually nothing, because the image header sits in the encrypted part |
| Text, code, script, CSV, log and SQL files | Nothing, because AoQin encrypts these 62 file types in full |

## Limits

- The 20 percent share is only the default. The attackers can choose a higher share, and at 100 percent nothing can be recovered. The share used is stored in every encrypted file and shown in the report.
- The share of recovered bytes is not the same as the share of usable files, because most formats store their header at the start of the file.
- The tool has not yet been tried on files from a real attack.
- AoQin overwrites only the first 100 KiB of each original file before deleting it. For larger files, the rest of the original may still be recoverable from a disk image with undelete tools, as long as nothing has been written to the disk since. This route is not part of the tool.

## Key-Based Modes

`--privkey` turns the tool into a full decryptor if the attackers' private key is ever leaked or seized. Each decrypted file is checked against the integrity tag AoQin stores at its end.

`--keyscan` is experimental. It searches a memory image or `pagefile.sys` captured during or shortly after the attack for the keys of individual files. It can only work if such an image exists, and it has not been tried on real memory.

## License

MIT
