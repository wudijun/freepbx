# FreePBX Admin Panel — Authenticated RCE Reports

Two authenticated remote code execution chains in the FreePBX administration panel, affecting versions **15, 16, 17** and the latest code on GitHub.

| Report | Vector |
| --- | --- |
| [Admin Panel File Inclusion RCE](file-inclusion-rce.md) | Unvalidated module upload + `include()` on user-controlled `rawname` |
| [Backup Upload Path Traversal RCE](backup-upload-rce.md) | `dzuuid` traversal → overwrite the `asterisk` crontab |

Both reports require administrator credentials and are provided for authorised security testing and defensive research. They are English translations of the original Chinese write-ups.

## Files

```
README.md                  ← this page
file-inclusion-rce.md      ← report 1
backup-upload-rce.md       ← report 2
images/
├── file-inclusion/01–14.png
└── backup-upload/01–14.png
```

GitHub renders Markdown automatically, so clicking either report above shows the formatted document with its screenshots — no GitHub Pages or HTML preview needed.
