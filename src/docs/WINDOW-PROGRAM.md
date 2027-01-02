# The window program

`AmigaVirusScan.exe` (`AmigaVirusScan` on Linux and the Mac) opens a window of its own. Drop Amiga floppy and hard disk images or archives (`.lha`, `.lzx`) on it, press
Scan to see which ones are infected and in which files, look into their boot blocks, and repair them. For scripts, use the
[command-line program](COMMAND-LINE.md).

The window with seven example images:

![The window: a list of disk images with their verdicts, and a report on the selected one.](images/readme/window-light.png)

## Your first disk

1. Start `AmigaVirusScan.exe`. How to start it on [Linux](GET-STARTED.md#linux) and the [Mac](GET-STARTED.md#mac).
2. Drop a disk image or a folder anywhere on the window, or press `Add files...`.
   The disks are listed as *NOT SCANNED*; nothing is checked yet.
3. Press `Scan`.
4. Look at the *Verdict* column. Red is a virus, amber is suspicious, green is clean. *Files* says how
   many files were checked and how many of them are infected.
5. Select a disk. The lower half shows why it got its verdict, what its boot code does, and a hex
   dump. The text can be selected and copied.
6. To clean the selected disk, press `Repair...`.

Click a heading in any list to sort by it, and click again to turn the order round. Drag the edge of a heading
to make that column wider or narrower.

Scanning never changes a file. A repair always asks first.

## Checking the files on a disk

At the first start the window asks whether to download the Amiga virus library:

![The question at the first start: download the Amiga virus library, or not now.](images/readme/library-question.png)

The library is what finds viruses in files. Without it only boot blocks are checked. *File > Download
the virus library* and *Settings > Scanning* do the same later.

A disk with infected files gets the verdict *VIRUS*. Select it, and the list names each infected file
with its virus:

![A disk with two infected files is selected; the list shows their names and the virus.](images/readme/infected-files.png)

- The report below also lists files that could not be read, for example on a damaged disk. Those were
  not checked.
- `Repair...` takes the viruses out of the files: see [Repairing](#repairing).
- Files *scrambled by the Saddam virus* cannot be read on an Amiga without the virus. The program
  unscrambles them in memory to check them; a repair puts them right on the floppy too. Such a file, and the
  disk it is on, is amber even when no virus is found in it.
- A file can be damaged on the disk and still be read, with blocks of another file in it. It is checked, and shown in amber as
  *damaged*: a virus that lay in the lost part is not found. It gets no repair.
- A file packed by PowerPacker, or after version 0.5.0 by Rob Northen's program, is unpacked in memory and checked. Packed floppies (`.dms`) are added and scanned like other
  disks, and never changed. LhA and LZX archives are opened: see below.
- A virus inside a file that is packed in another way is not found.
- A hard disk image (`.hdf`) has no floppy boot block, so only its files are checked. It is listed
  under *Files not checked* when that was not possible.

## Checking archives

Archives (`.lha`, `.lzh`, `.lzx`), such as WHDLoad games, are added and scanned like disks. They have no boot block, so only their
files are checked, with the virus library.

Installed games often keep their floppies as files in the archive, `Disk.1` and so on. These are opened too: their
boot blocks and files are checked. In the tree such a floppy is a line of its own with its files below it. An
archive inside an archive, or on a disk, is treated the same way.

![An archive is selected; the tree shows an infected file on a disk image inside it.](images/readme/archive.png)

An archive is only read, never changed. When one has an infected file, delete the archive, or unpack it and leave that
file out. `Open disk` lists its files, and they can be read and copied to the PC.

## Reading about a virus

When a disk or file with a virus is selected, the lower half has a link for each virus, *Read about
SCA Virus* for example. It opens the page about that virus in the Amiga Virus Encyclopedia of Virus Help
Team, in your web browser. A virus without a known page of its own gets a link to the encyclopedia's
index. The program itself does not go online for this.

## The side panel

One row for each verdict, with the number of disks. Click a row to see only those disks;
*All disks* shows everything again. The View menu makes the panel narrow or hides it.

## The Directory tree

*Directory*, in the side panel under *Disks*, shows the same disks as a tree:

![The window with the Directory tree in the side panel: the folder that was added, the disks in it, and one disk opened down to an infected file.](images/readme/directory.png)

- The top lines are the full addresses of what you added with *Add files* or *Add folder*, on this
  computer or on the network, for example `D:\Amiga` or `\\server\disks`. Folders without a disk image
  are left out.
- Open a disk that has been scanned to see its folders and files, and what was found in each file.
- The dot on the picture of a folder has the colour of the worst disk in it.
- Select a line to read about it in the lower half. The disk it is on is selected in the list too.
- Drag the right edge of the side panel to make it wider, or the line above *Directory* to give the
  tree more room. Point at a long line to see all of it.
- Right-click a line to scan or remove everything
  below it, or to repair the disk.

A disk on a network share or drive that is not there now gets the line *Not connected*, and the other
disks are still scanned.

## Looking at the files on a disk

Select a disk and press `Open disk`, press `Enter` or double-click it. A tab opens with everything that is on
the disk; it does not have to be scanned first.

![The tab of an opened disk: its folders left, the files of one folder right, an infected file selected and shown below.](images/readme/disk.png)

- Left are the folders, right the files of the open folder. The picture of the open folder is filled with colour, and its
  name is bold. Double-click a folder to go into it; `Backspace` goes back up.
- The picture in front of a file is chosen by its name: program, text, picture, sound, packed file or any other.
- For each file the list has its size, the date it was changed, its protection letters, what the scan found, and
  its comment. An infected file is red, and so is a folder with one in it.
- The selected file is shown below, as text or as hex. The program picks the one that fits the file; once
  you pick one, it stays. `Ctrl+C` copies the selected lines.
- On a damaged disk a folder can be incomplete. A line above the list then says so, with the damaged block.
- Two files of one name are both listed, and both can be opened, copied, renamed and deleted.
- Several disks can be open, each in its own tab. A file or folder picked in the Directory tree opens at that place.

The disk image is changed only by [Rename and Delete](#renaming-and-deleting-files) and by
[Unscramble](#unscrambling-files), and they ask first.

### Copying files to the PC

`Copy to PC...` copies the selected files and folders to a folder you pick, and `Copy whole disk...`
copies everything into a new folder named after the image. Files can also be dragged from the list to a folder
in Windows Explorer, or the file manager of Linux or the Mac.

- Before a file with a virus in it is copied, the program asks. *Leave out* copies the rest.
- Before a file on the PC is replaced, the program asks. *Keep mine* copies only those that are not there yet.
- Dragging cannot ask, so infected files are not dragged, and neither is more than 64 MB. The buttons do both.
- A name that Windows does not allow, such as `AUX` or one with a `?` or `*` in it, is changed. The program says which.
- A file scrambled by the Saddam virus is shown and copied as it was before.
- The date goes along. Comments and protection letters do not, as files on a PC have no place for them.
- A file that cannot be read, for example on a damaged disk, is left out, and the rest is copied. The program lists each one with the
  reason.

### Renaming and deleting files

Right-click a file in the list and choose `Rename...` (`F2`) or `Delete...` (`Delete`). Several selected files can be
deleted together. This works on floppies and on hard disks. Folders cannot be renamed or deleted.

![The right-click menu of the file list: Copy to PC, Copy whole disk, Rename, Delete and Unscramble.](images/readme/disk-menu.png)

The question before a file is renamed, and the one before a file is deleted:

![The question for a new name, with the name in a box and the buttons Rename and Cancel.](images/readme/rename-question.png)

![The question before a file is deleted: it names the file and says where the old image is kept.](images/readme/delete-question.png)

- The program asks first. The whole image as it was before your first change is kept beside the new one as
  `<name>.before-change.bak`. As long as the window is open and nothing else changes the image, later changes do not
  make more copies.
- The work is done in a copy. The program compares every other file on the disk before the copy takes the image's place.
- A file that the Amiga protects against deleting is deleted all the same; the question says which ones are protected.
- A name has at most 30 characters, without `/` and `:`.
- When a file cannot be changed, for example because the disk is damaged, the red strip says why and the image stays as it was.

### Unscrambling files

A file that the Saddam virus scrambled is amber in the list. Right-click it and choose `Unscramble...` to put it right on
the disk itself. Several selected files are done together. Other files on the disk stay as they are.

- The program asks first. The whole image as it was is kept beside the new one as `<name>.before-repair.bak`.
- This takes no virus off the disk. When a scan found the Saddam virus on it, the question says so: it can scramble files
  again on an Amiga. `Repair...` on the *Disks* tab takes it off, and unscrambles everything at once.
- Only floppies can be unscrambled, not hard disks.
- When the disk was scanned, `Unscramble...` can be chosen only for a scrambled file.

A disk that has no AmigaDOS file system, as many games do, cannot be opened. The red strip says why.

## Repairing

**Infected files.** The question names every file, those that will be deleted first:

![The question before infected files are repaired: one is deleted, two are repaired.](images/readme/repair-files-question.png)

| Choice | What happens |
|---|---|
| *Repair and delete* | viruses are taken out of programs, and files that are nothing but a virus are deleted |
| *Repair, delete nothing* | viruses are taken out of programs; the other infected files stay on the disk |
| *Cancel* | nothing |

A disk that also has an infected boot block gets the standard one at the same time. The whole image as it was is
always kept beside the new one as `<name>.before-repair.bak`. To undo the repair, delete the new image and give
the old one its name back. Some files cannot be repaired, for example when they are cut short; the question says so and
they stay as they are. A tab with the files of the disk is opened again after the repair.

**The boot block.** When only the boot block is concerned, the question is:

![The question before a repair, with the buttons Install standard boot block, Remove boot code and Cancel.](images/readme/repair-question.png)

| Choice | What happens |
|---|---|
| *Install standard boot block* | the disk gets Commodore's standard boot block and starts AmigaDOS as a normal disk does |
| *Remove boot code* | the disk no longer starts by itself; its files stay readable |
| *Cancel* | nothing |

`Repair all infected...` takes the viruses out of the files on every disk in the list, and gives every disk with a
virus or suspicious boot code the standard boot block, after one question for all of them. The question has room
for 15 lines and says how many more there are; the report of each disk names all its infected files.

The old boot block is saved beside the image as `<name>.bootblock.bak`. To put it back, or to use
the boot block of a clean copy, choose *Repair > Write boot block from file*. *Repair > Save boot
block to file* makes such a file from the selected disk.

## The log of changes

Everything the program changes on a disk image is written in a log: a repair, a replaced boot block, unscrambled,
deleted and renamed files. Press `Ctrl+L`, choose *Repair > Log of changes*, or press the page picture in the bottom
row. It opens in a tab, the newest entry first:

![The Log tab with four entries: files deleted, a file renamed, a virus taken out and a boot block replaced.](images/readme/log.png)

Each entry has the time, the disk image, what was done to each file, and where the old image or boot block is kept. The
[command line](COMMAND-LINE.md#repair) writes in the same log. It is a plain text file, `changes.log`; the tab shows
where it is, and `Open the file` opens it in the PC's own text program. The program never takes anything out of it.

## Menus and keys

| Menu item | Key | What it does |
|---|---|---|
| File > Add files | `Ctrl+O` | adds disk images to the list, without scanning them |
| File > Add folder | `Ctrl+Shift+O` | adds every disk image in a folder to the list, without scanning them |
| File > Open disk | `Enter` | shows the files of the selected disk in a tab |
| File > Scan | | checks every disk in the list that is not scanned yet |
| File > Scan again | `F5` | checks every disk in the list, also those already scanned |
| File > Download the virus library | | gets the library that checks files, after a question |
| File > Remove from list | `Delete` | takes the selected disk off the list, or every disk in the folder when a folder is selected in the Directory tree; no file is changed |
| File > Clear list | | empties the list; no file is changed |
| File > Settings | `Ctrl+,` | opens the Settings tab |
| Repair > Repair this disk | `Ctrl+R` | takes the viruses out of the files and the boot block of the selected disk |
| Repair > Repair all infected disks | | does the same for every infected disk in the list |
| Repair > Write boot block from file | | writes a saved boot block onto the selected disk |
| Repair > Save boot block to file | | saves the selected disk's boot block |
| Repair > Log of changes | `Ctrl+L` | shows what was changed on disk images |
| View > Directory | | opens the side panel and goes to the Directory tree |
| View > Side panel | | open, narrow strip or hidden |
| Help > About | | version and credits |

## Settings

![The Settings tab, open at its Scanning section.](images/readme/settings.png)

| Section | What is there |
|---|---|
| Appearance | colour theme; applies at once. Picking a theme turns Follow Windows off |
| Scanning | look in sub-folders when a folder is added; check the files on each disk; download the virus library |
| Repair | save the old boot block before a repair |
| Storage | the folder where the program keeps its own files, by default `%USERPROFILE%\AmigaVirusScan`, or `~/AmigaVirusScan` on Linux and the Mac |
| About | version and credits |

The same window in the *Workbench Blue* theme:

![The window in the blue, white and orange of Workbench 1.3.](images/readme/window-workbench.png)

## Control by other programs (MCP)

While the window is open, other programs on the same computer can drive it through an MCP server
(Model Context Protocol) at `http://127.0.0.1:5723/mcp`. It starts and stops with the window, and
its address is shown at the bottom right. If another program has the port, a red strip says so and
the server stays off.

Every menu item is one tool, for example `ui_scan_add`, `ui_scan_start`, `ui_repair_start` and `ui_state`. The tools
act on the same window you see. `ui_disk_open`, `ui_browse_list`, `ui_browse_read` and `ui_browse_copy` go through the files of a disk, `ui_browse_unscramble` puts scrambled ones right, and `ui_browse_rename` and `ui_browse_delete` change the selected files. `ui_log_read` gives the log of changes. A repair or another change started this way shows its question on screen like any
other, and nothing is changed until it is answered: by you, or by the other program with
`ui_dialog_answer`.

The server listens on this computer only and has no login, so any program running here can use it.

## What it does not do

It does not unpack files packed in another way than LhA, LZX, DMS, PowerPacker and (after version 0.5.0) Rob Northen's program, does not change those, and cannot repair every infected one. Hard disk partitions with another file system
than AmigaDOS's own (PFS, SFS) are not checked. Compressed images (`.adz`,
`.adf.gz`, `.dms`) are scanned but not repaired; unpack them first. Files on a disk can be
renamed and deleted, but not added or edited.
