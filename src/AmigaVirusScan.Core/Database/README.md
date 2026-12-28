# The boot block database

The three XML files in this folder are the database of **Amiga Bootblock Reader 6.0** by Jason
and Jordan Smith. They are the work of those authors, not of this project, and they are kept here
byte for byte as published.

| File | What it holds |
|---|---|
| `brainfile.xml` | 2,764 known boot blocks, recognised by CRC-32 and by seven (offset, value) pairs |
| `searchbrain.xml` | 314 known boot blocks, recognised by a run of bytes |
| `catlist.xml` | the 30 class codes and their names |

Where they came from: the repository <https://github.com/jasonthesmith79/AmigaBootBlockReader>,
folder `bin/Debug/net472`, commit `0990f4ca7a8e51983479c4398dcc3edaacffe3b0`.

That repository carries no licence text. The MIT licence of this project covers this project's
own code and does **not** cover these three files.

The build embeds the files in `AmigaVirusScan.Core.dll`. `.gitattributes` in the repository root
marks them `-text` so git never rewrites their line ends.

`virus-pages.txt` is not part of that database. It leads from a virus name to its page in the Amiga Virus
Encyclopedia, and is made by `src/eng/make-virus-pages.py`; run that again after a change of database.

To move to a newer database, replace the three files with the newer ones from the same folder of
that repository and run the tests. `BootBlockDatabaseTests` holds the record counts and will say
what changed.
