# File versions

Whenever you replace a file in Kerosene, the previous encrypted blob stays put
as a **version**, so you can download, restore, or delete earlier copies
whenever you need to. The on-disk format is in [FORMAT.md](FORMAT.md) section 15.4.

## When a version is created

| Where | What creates a version |
|---|---|
| Web app | Uploading a file with an existing name and choosing **Replace** (you can also pick **Keep both** or **Skip**, with "do this for the rest") |
| Command line | `kerosene import SRC --replace`: files whose size or modification time changed are replaced |
| `kerosene mount` | Saving edits to an existing file from any desktop app |
| Restoring a version | The current content becomes a version too, so any restore can be undone |

## Viewing and using versions

- **Web app**: select a file and open **Details**. The Versions section lists
  each saved version's date and size with Download, Restore, and Delete buttons.
  Downloads are named `name (version YYYY-MM-DD HH.MM.SS).ext` (UTC).
- **Android**: tap a file's ⋮ menu → **Versions**, where you can Save or
  Restore any earlier copy.
- **Command line**:

  ```sh
  kerosene versions /Documents/report.pdf              # newest first
  kerosene versions /Documents/report.pdf --restore 2
  kerosene versions /Documents/report.pdf --delete 3
  kerosene versions /Documents/report.pdf --url https://192.168.1.20:8443
  kerosene export ~/out --versions                     # writes versions beside each file
  ```

## Retention

By default, Kerosene keeps a version if it is among the newest **10** versions
of that file or younger than **30 days** — whichever keeps more. You can adjust
both limits under **Settings → Versions** in the web app (which also shows how
much space versions take up) or from the command line:

```sh
kerosene versions --settings
kerosene versions --settings --keep 5 --days 14
```

Lowering the limits cleans up older versions right away. Clients also prune
when creating a new version and once a day after unlock; the server itself
never prunes versions because it cannot read the timestamps.

## Trash

Versions travel with their file: they stay hidden while the file is in the
trash, come back if you restore it, and are permanently removed when you empty
the trash.
