# Backup

Snapshots taken before an edit, so any change can be reverted without touching
git history.

```
backup/
└── 20261211-182808/
    ├── MANIFEST.txt
    └── MHTLab.py        the file exactly as it was before the rotation patch
```

## Restore

```bash
cp backup/20261211-182808/MHTLab.py .
```

## Verify

```bash
shasum -a 256 backup/20261211-182808/MHTLab.py
```

The hash is recorded in `MANIFEST.txt` so you can confirm the copy is intact.
